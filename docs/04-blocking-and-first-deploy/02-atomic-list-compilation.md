# Atomic List Compilation

Tracked in [#33](https://github.com/bitcldr/tadoru/issues/33).

## What

A refresh pass turns the bytes of a source into a compiled set away from the query path. It
checks the result against gates, and then makes it current with one pointer write. Until
that write, the query path tests names against the set it already had.

A source that fails keeps the content it had. That covers a host that is down, a body that
is not a list, and a list that lost most of its names overnight.

Every source carries a record. The content-bound half travels with the compiled file: the
URL, the validators, the checksum of the body, and the counts. The attempt half is a small
separate file: when this server last asked, what refused the last try, and which content it
refused.

> Note (ADR-337): the read, the publish and the load of a list file follow ADR-337. The pass
> reads a list file from the generation of its revision, not from the checkout. The publish
> compares the SHA-256 digest that the revision records, and a start serves a stored set only
> where the file of the running revision has the checksum that the set records. Where this page
> says that the pass reads the file in the config root, read it as the file of the generation.

## Why

Two failures are the reason this is a feature rather than a paragraph in
`01-blocklist-engine.md`.

The first is a swap that is not atomic. A set rebuilt in place answers wrongly for as long
as the rebuild takes. Two million names take seconds to sort, and a home network asks
hundreds of questions in a second. Half of a blocklist blocks half of the advertising, and
none of it explainably.

The second is a source that fails quietly. A provider behind a proxy answers with an HTML
error page, and the page holds no names. A list that moved answers 404. A source under
maintenance answers an empty body. Each of those compiles into a set that blocks nothing.
Nothing in the answer path notices, because a name that is not in the set is a name this
server forwards. The operator finds out from the advertising on their television, days
later.

So the rule is the one the configuration write path follows (ADR-013). Build beside what is
running, check it, and swap one pointer. What is different here is the source. It is
somebody else's file, so this feature also decides which new versions are not worth having.

## Spec

No RFC.

### One pass, and the order of its steps

A pass runs per source. Every step can end the pass for that source, and the end is always
the same. The source keeps the content it has, and its attempt record says what happened.

1. **Fetch.** Conditional where a compatible artifact exists, and unconditional otherwise.
   The timeout, the redirect rule and the decoded byte limit are `01-blocklist-engine.md`. A
   304 answer says the body on disk is current, and the pass ends there with nothing to read.
   Where the artifact on disk was compiled under settings this revision does not name, there is
   no request at all: the pass starts at step 2 with the stored body. Review found that a 304
   after a change to the reader is work to do rather than work avoided, and found the order it
   has to happen in. The decision is made **before** the fetch, because a fingerprint that does
   not match takes the validators away, so no 304 would ever come back and the stored body would
   never be reached.
2. **Read.** Every line through `read_line`, which produces names and the six counts.
3. **Cheap gates.** The counts alone refuse a body that is not a list. This runs before the
   compile, so an HTML error page never reaches a sort.
4. **Compile.** The buffers and the sorted offsets of `01-blocklist-engine.md`.
5. **Content gates.** The floor, the continuity share, and the size bounds, which need the
   compiled set.
6. **Publish.** Write the body, write the artifact, and then swap the pointer the query path
   reads.

Step 6 is in that order because the artifact is the commit point and the body beside it is a
cache. A restart part way through finds the old artifact, and the new body beside it is dropped
for not being the one that artifact names. So it never serves a set no gate saw, and the cost of a
crash is one fetch.

What was built keeps the artifact usable where the body is missing or does not match, which this
file did not say. The first version refused the pair, and that threw away working content because
the cache beside it was half written. Review found it.

### The gates

| Gate                | Refuses when                                                              | Because                                                       |
| ------------------- | ------------------------------------------------------------------------- | ------------------------------------------------------------- |
| Decoded size        | The decoded body passes `max_source_bytes`, default 64 mebibytes           | A source is not a way to fill this machine's memory or disk    |
| Not a list          | Invalid lines are more than `max_invalid_percent` of the candidate lines, default 20 | An HTML error page reads as thousands of invalid lines        |
| Floor               | Fewer than `min_rules` unique rules of the action of the source, default 100. Block rules for a block source, allow rules for an allow source (`11-console-parity/02-allow-and-block-lists.md`) | An empty body compiles into a set that blocks nothing          |
| Floor, for a file   | A `path` source holding no rules at all                                    | A file in the config root is what the operator typed, so three names are three names. Zero is a truncation |
| Continuity          | Fewer than `min_share_percent` of the previous rules are still there, default 50 | A list that lost half its names is a broken publisher rather than an edit |
| Compiled size       | The buffer passes `max_compiled_bytes`, default 256 megabytes              | The offsets are `u32`, and a machine has a budget              |
| Declared count      | The rules read are more than `max_count_drift_percent` below the count the header declares, default 5 | A body cut short by a proxy or a full disk reads as a smaller list that passes every other gate |
| Duplicate publisher | Two enabled sources hold the same body checksum                           | The same list under two names counts its names twice in every report |

Most of those are numbers an operator sets per source as well as globally. A source
publishing 40 names is real, and its `min_rules` is its own business.

The floor applies to a published list rather than to a file the operator wrote. Running the
server against a file of one name showed why: the gate refused it, and the operator had
written exactly what they meant. What a local file does do is get truncated, so a file of no
rules at all is still refused. A published body that arrives empty is the case the hundred is
for.

The two byte limits come from the biggest list on offer rather than from a round number. The
threat-intelligence feed in `01-blocklist-engine.md` is about 2.4 million entries and 46
megabytes of text. At the 23.1 bytes per name measured there, it compiles to about 55
megabytes. So 64 mebibytes of body and 256 mebibytes of compiled set hold it with room. A
source far past that is one this machine was not asked to carry.

A candidate is anything the reader was meant to make a rule of, which is everything it did
not ignore: a comment, a blank line, a real hosts mapping and the machine's own names are all
ignored. So the invalid share is invalid rules over candidate rules, and both count the same
thing. A hosts line of three names is three candidates, because it is three rules somebody
wrote. Counting the line once instead made one bad name in such a line read as 200 percent
invalid, which review found. A body with no candidates at all divides by nothing, so the share
is skipped and the floor gate refuses it for holding no rules.

The continuity gate compares the **rules** rather than the count. A rule is its shape
and its name together, so an exact rule and a subtree rule for one name are two rules.
Both sets are sorted, so the overlap is one merge over two arrays. A count comparison
passes a body that replaced every name with a different name, and that is what a
hijacked or misconfigured source looks like. It also passes a body that turned every
subtree rule into an exact one, which blocks far less while counting the same. Review
found both, and it found the wording below.

The gate refuses where the retained share is **below** the setting. At exactly half, the
list is kept. The default of 50 therefore means "losing more than half is refused", and the
tests say so with 40 and 60 rather than with 50.

The continuity gate is skipped where the source has no content yet, which is the first pass
on a fresh state root. Without that, no first fetch passes.

A refused source is not an error the server stops for. It logs at warning level with the
gate and the numbers, its attempt record carries both, and the next interval tries again. An
operator sees a source that has not succeeded for a day, and the record says why.

The declared count gate reads what the publisher wrote in the header. Hagezi writes
`# Number of entries: 223220` and OISD writes `# Entries: 56081`, and both numbers are
generated with the file. So a body that reads as fewer rules than that is a body that lost
something on the way. This is the gate that catches a truncated download, which the floor
and the continuity gate both pass where the truncation is small. A count above the declared
one is a warning rather than a refusal, because our reader drops names the publisher counted.

A header with no count is not a refusal. The gate is skipped, and the record says the
publisher declared nothing.

The duplicate publisher gate is a warning rather than a refusal. Two names for one list is a
mistake and not a hazard, and the record of the second source names the first.

### A publisher that removes names on purpose

The continuity gate holds a list at its old content until somebody agrees to the new one.
That is right for a broken source and wrong for a publisher who cleaned their list, so there
is a way past it:

```bash
# Take the content this gate refused, named by its checksum.
tadoru blocklist accept oisd-small --checksum 8f14e45fceea167a...
```

The checksum is required rather than convenient. It is the one the record shows for the
refused body. So the command names one body rather than "whatever arrives next", and it
cannot become a habit that turns the gate off. Review found that a count is too weak for
this: two different bodies share a count.

`accept` bypasses the continuity gate and nothing else. A refused body still has to pass
the floor, the invalid share and the size bounds. Those refusals are not about a baseline
an operator can disagree with. The next pass compares against the accepted
content, so the gate protects the new baseline at once.

A source that stays refused is reported as stale. What staleness measures is the last
**successful** check rather than the age of the content. A source that answers 304 for a
year is current, and its content is a year old. `/api/blocking/sources` carries both
times, and the metrics carry the age of the last success as a gauge. So an alert on it
catches the case where nobody read the log.

### The publisher's expiry shortens the interval

Both publishers declare one. Hagezi writes `# Expires: 8 hours` and OISD writes
`# Expires: 1 hours`, and each is a statement about how often that file changes.

The rule is one-sided. A declared expiry shorter than the configured `refresh_hours`
shortens this source's interval, and a longer one changes nothing. The floor is
`min_refresh_minutes`, default 60, so a list declaring five minutes is fetched hourly
rather than twelve times an hour.

Why honor it at all: a list that changes every eight hours and is fetched every 24 is a list
two thirds stale. Why bound it: the publisher decides their cadence, and this machine decides
what it can afford. A source with `refresh_hours` set on the source itself wins over both,
because that is an operator naming a number for one list.

The record carries the declared expiry beside the interval in use, so the number an operator
reads is the number this server acts on.

### Validators belong to the content that was accepted

The artifact carries the entity tag and the `Last-Modified` of the body it was compiled
from. A conditional request sends those, and only those, and only where the URL the record names is
the URL the configuration names now. A validator belongs to a resource, so sending one to another
address asks whether that address holds a body it has never seen.

A refused body's validators are never stored as the artifact's own. Storing them makes the
next 304 mean "you already have this", which is a lie about content this server refused. The
attempt record keeps the refused body's checksum instead. A source publishing the same
refused body every hour is then one line in the record rather than a mystery.

`If-Modified-Since` carries the origin's `Last-Modified` header. The local fetch time is not
an HTTP validator, and sending it asks a question about somebody else's clock. Review found
that.

### What is on disk, and what ties it together

| File                          | Holds                                          |
| ----------------------------- | ---------------------------------------------- |
| `blocklists/<source-id>.body` | The body, as this server read it               |
| `blocklists/<source-id>.bin`  | The compiled set, and the content-bound record |
| `blocklists/attempts.toml`    | The attempt state of every source              |

The body is kept, which reverses the first draft of this file. Review was right that
throwing it away turns every change to the reader into a network dependency. It also
conflicts with the promise in `00-project/05-storage-layout.md` about what a lost
blocklist costs. A body is a few megabytes against 50 for the compiled form.
Keeping it buys three things. A reader change recompiles with no fetch. A 304 answer is
enough after a format bump. And a source that goes offline for good is still readable.

What was built keeps the body **decoded** rather than as it was transferred, which this file
planned the other way. Three reasons, and the first is the one that decided it. The duplicate
publisher gate compares one source's body checksum with another's, and two publishers of one list
compress differently, so a checksum over the transferred bytes compares compression rather than
content. The second is that a stored body needs no decoder on the way back in, which is one fewer
way a start fails. The third is that the fetch decodes as it reads, with the limit on the decoded
stream, so keeping the transferred bytes as well means holding both in memory during a fetch. The
cost is disk: about 4 megabytes against 1.6 for a normal list, and 46 against 7 for the biggest
feed on offer. The `encoding` field stays in the format and is empty, so a later build that keeps
the transferred bytes has somewhere to say what they were encoded with.

The artifact is the commit point, and the body beside it is a cache. The artifact names the
checksum of the body it was compiled from, so the two are either a matched pair or they are
not. A body whose checksum is not the one the artifact names is dropped and fetched again,
whatever it holds.

That one rule is what makes two files crash-safe. A pass writes the body first and the
artifact second, and the artifact is written only after the gates pass. A crash between them
leaves a new body beside an old artifact. The checksum says so, and the stray body is
dropped rather than compiled. Compiling it publishes content the gates never saw. Review
found the missing marker, and this is it.

The attempt state is its own file, because nothing else changes when it does. A source
checked every hour and refused every hour writes 24 attempt records a day. Rewriting 50
megabytes for each of them is work nobody asked for. Review found that too.

All three paths are new rows in `00-project/05-storage-layout.md`, with the scope, what
losing each one costs, and whether it is secret.

### The artifact format, written out

Little-endian throughout, and every length a `u32`.

Version 2 added the two cancellation counts, with the Adblock reader (`03-abp-syntax.md`). A file
of another version is refused, which costs one fetch of every source at the first start of the new
build: the body beside the artifact is read through the artifact, so a version this build cannot read
takes the body with it. That is the price of a format change rather than a defect of one, and it is
not the price of a **reader** change: a reader change moves the inputs fingerprint, and the pass then
compiles the stored body again with no fetch. Review read the two as one thing.

```
magic        "ARBL"                                     4 bytes
version      format version, 2 today                    u16
inputs       blake3 of the inputs fingerprint below     32 bytes
id           the source id                              u32 length, then bytes
url          the URL or the path it came from           u32 length, then bytes
etag         the entity tag, or empty                   u32 length, then bytes
modified     the origin's Last-Modified, or empty       u32 length, then bytes
encoding     how the stored body is encoded, or empty   u32 length, then bytes
local        a path source's size and modification time  u64 and i64, zero (see below)
fetched      seconds since the epoch                    i64
body         blake3 of the body as fetched              32 bytes
counts       lines, candidates, rules, duplicates,      9 x u32
             ignored, unsupported, invalid, cancelled,
             cancels unmatched
unread       the shapes inside `unsupported`:            7 x u32
             modifier, regex, wildcard, leading dot,
             cosmetic, url, other
declared     the count the header declared, or zero     u32
expires      the expiry the header declared, in          u32
             minutes, or zero
title        the list's own title, or empty             u32 length, then bytes
listver      the list's own version, or empty           u32 length, then bytes
sets         four sets, in this order: block_exact,     per set:
             block_subtree, allow_exact, allow_subtree  u32 entries,
                                                        u32 buffer bytes,
                                                        the offsets,
                                                        then the buffer
checksum     blake3 of everything above                 32 bytes
```

The inputs fingerprint is what makes a stale artifact detectable. It covers what the
compiled bytes depend on: the format, the `subtree` setting, the `exceptions` setting, the
normalization rules and the compiler version. A change to any of those means the compiled
set is not what this build produces. The artifact is then ignored, and the body is compiled
again with no fetch. Without the fingerprint, a change to the reader is invisible and the
old set keeps serving. Review found that as well.

The `unread` counts are the breakdown `03-abp-syntax.md` needs. One number called
`unsupported` cannot answer "nine modifier rules and 22 regular expressions", and that is the
answer an operator wants when a list stops working.

The `title` and `listver` fields are the publisher's own words about the file, taken from
the header. Hagezi's pro list gives its title as `HaGeZi's Multi PRO` and its version as
`2026.0914.0815.27`. An operator reading a record wants those rather than a URL. A question
about one bad rule starts with which version of which list.

The `encoding` field is what makes the stored body readable later. A body kept as it
arrived is often gzip, and a reader that guesses at that is a reader that fails after a
format bump. A `path` source has no entity tag, so its size and modification time are its
validators, and they live in the same header. Since 11.02 task 12, `local` is zero for every
source: a pass reads a list file from the generation of its revision, so the revision and the
blake3 in `body` name the file (`11-console-parity/02-allow-and-block-lists.md`).

The URL is recorded beside the fingerprint and is not part of it. Two reasons. The compiled
bytes do not depend on where the body came from. And a URL edit has to leave the old content
serving while the new URL is fetched, which the section below says. Putting the URL in the
fingerprint made every URL edit empty the source at once, which is the opposite of that.
Review found the contradiction.

A read is bounded before it allocates. The file is read whole up to a hard cap. The
trailing checksum is checked over those bytes. Only then are the lengths inside trusted.
A length field is a number somebody else writes. Allocating from it before the hash is
checked is how a crafted file exhausts a machine. A trailing byte past the last section
is a refusal rather than something to ignore.

A checksum that matches says the file is the one this server wrote. It says nothing
about the shape inside, because this server can have written a set with a bug in it. So
the loader also checks the structure: every offset inside the buffer, the offsets
ascending, and the last one equal to the buffer length. Every entry has to be a run of
length-prefixed labels that ends where the entry ends. A set that fails any of those is
a source that did not load. Review found this, and the matcher's safety rests on it: a
lookup binary searches these bytes and reads them as labels.

The checksum is also what a truncated file fails. A full disk stops a write halfway, and a
set loaded from half a file blocks the names that reached the disk and no others.

The artifact write takes the durability error rather than logging it. `config::atomic::write`
flushes the file and warns where the directory flush fails. That is the right answer for a
configuration file and the wrong one here: publishing a set in memory after an undurable
rename means a restart serves something else. So the artifact writer keeps its own result,
and a failed flush means the pass did not publish. Review found this, and the note belongs
beside `atomic::write` as well.

### A start serves what is on disk, and fetches what it cannot serve

A start loads each enabled source: the artifact, its checksum, its version and its inputs
fingerprint. A source that loads is served at once. Then:

- Sources that loaded wait for the ordinary interval, with jitter.
- A source that did not load gets a pass **now**, with no jitter, and a backoff of 30
  seconds doubling to 15 minutes while it keeps failing.

That covers the first start on a fresh state root, a damaged file, a format bump, and a URL
change. The first draft of this file sent all of those to the ordinary timer, which left a
source blocking nothing for up to a day. Review found it, and my own sentence about "seconds
after the socket opens" was true for one case and wrong for four.

`/api/health` stays degraded while any enabled source is empty. A dashboard showing green
while nothing is blocked is a dashboard hiding this feature failing.

A file that does not load is not a start that fails. A resolver that answers is worth
more than a blocker that is complete. The log and the health endpoint say which sources
are empty and why.

### A changed URL keeps blocking until the new one is good

A source whose configured URL differs from the artifact's URL is fetched at once. The
old content keeps serving until the new content passes the gates. The first draft
refused to serve the old content, which turns a typo in a URL into an hour with no
blocking. The source id is the identity, and the URL is where the content lives. A URL
edit is therefore a relocation rather than a new list. An operator who means a different
list writes a new id, and `01-blocklist-engine.md` says why.

### The swap: policy from the revision, content from the pass

Two values reach the query path, and each one has one writer.

| Value                                    | Owner            | Changes when               |
| ---------------------------------------- | ---------------- | -------------------------- |
| The blocking policy, and the manual sets | The generation   | A revision becomes current |
| The compiled source sets, by id          | The refresh task | A pass publishes           |

The policy is part of the published configuration snapshot, which is how the pipeline already
reads a revision (`03-config-store-and-api/07-hot-reload.md`). It names which sources each
group uses, and it carries the operator's own compiled sets.

The content is a map in its own `ArcSwap`, keyed by the source id **and** the inputs
fingerprint the artifact carries. The fingerprint is in the key because a compiled set is
not a fact about the body alone. It also depends on the format, the `subtree` rule, the
`exceptions` scope and the normalization, which are settings a revision carries.

So the policy names, per source, the id and the fingerprint its own revision implies. A
request looks up that pair. A set compiled under the settings of an older revision is
not found. That source is empty for this revision until a pass recompiles it from the
stored body. The recompile costs no fetch.

Two drafts got this wrong in opposite ways. The first put the policy and the content in one
value, which published a source list from revision 4 beside groups from revision 5. The
second keyed the content by id alone, which serves a set compiled under settings nobody is
running. Review found both.

A pass that finishes after its source left the configuration publishes nothing, because the
policy no longer names that id. The pass also deletes the files, which is the paragraph
below.

The load is one atomic read per value. A worker part way through a request keeps what it
loaded and finishes against it. No lock, and no request waits for a pass.

What it keeps is the whole map of sets, not the one set it is about to search. Every unchanged set
in the new map is the same allocation as in the old one. So the two maps together cost one map of
pointers plus the set that changed. The old set lives until the last request holding the old map
finishes. That is the "twice one source" of the paragraph below. Review asked for it in writing,
because the first draft said a request pinned one artifact. An atomic swap of a map pins the map.

### Passes do not overlap, and the peak is what it is

One pass at a time, and sources inside a pass one after another. A manual refresh while a
pass runs is refused with "a pass is running" rather than queued. A queue of refreshes is a
way to ask this machine to do the same work five times.

The memory a pass holds is worth stating plainly, because the first draft understated
it. At the moment of publishing, the process holds four things. Every set that is
current, the new set for this source, the decoded body, and the builder's own working
memory. So the peak is the resident total plus about twice one source.
`max_compiled_bytes` bounds one source, and `/api/blocking/sources` reports the total.
That total is what an operator on a small machine reads before adding a fourth list.

The compile runs on a blocking thread rather than on the runtime. Sorting two million offsets
is milliseconds of solid work, and the runtime is answering queries. This is the same rule
the state stores follow for their writes.

### What an operator reads and asks for

`/api/blocking` is the configuration resource phase 03 reserved
(`03-config-store-and-api/09-http-api.md`). The content sits under it:

| Route                                     | Role     | Does                              |
| ----------------------------------------- | -------- | --------------------------------- |
| `GET /api/blocking/sources`               | Reader   | The record of every source        |
| `POST /api/blocking/sources/{id}/refresh` | Operator | Start a pass now                  |
| `POST /api/blocking/sources/{id}/accept`  | Operator | Take the content the gate refused |

A record holds the id, the URL, and whether the configuration has it enabled. It holds
the rules in the set that is current, `fetched_at` and `checked_at`. It holds the state,
which is `ok`, `refused` or `empty`. And it holds the problem where there is one, beside
the six counts.

The command line reaches those routes through the socket while a server is running, which
is how `tadoru config apply` already works. With no server running, `tadoru blocklist
refresh` takes the state root's lock and runs the pass itself. The refresh task is the
only writer of `blocklists/`. A command reaching those files while a server runs is a
second writer.

ADR-025 admits the kernel's word about a caller on the socket for the configuration and
revision routes, and for those only. These two routes are neither. So this phase appends
an ADR that names them and says why an operator on the machine is the right authority for
them. Without that ADR the command needs a token, so a homelab operator with a shell
needs an account to refresh a list. Review found the gap, and the answer is a
decision rather than a quiet extension of an old one.

### Metrics

The names below were written `tadoru_*`, and what was built is `dns_*`. The prefix names the
domain rather than this program (`01-wire-format-and-transports/09-observability-skeleton.md`), and
every other metric in the server follows that. The outcome label is the record's own word rather than
the four listed here, because `blocklist::record::State` gained `recompiled` and `failed` after this
section was written.

- `dns_blocklist_rules{source}` - rules in the current set, a gauge. Note of 2026-11-06: the
  gauge is now `dns_blocklist_rules{source, action}`, and it counts the rules of the action of the
  source, with 0 for the other action (`11-console-parity/02-allow-and-block-lists.md`, task 4).
- `dns_blocklist_bytes{source}` - compiled bytes, a gauge, so the total is visible.
- `dns_blocklist_check_age_seconds{source}` - how long since a pass over the source worked, a
  gauge. This is the one to alert on. It was written here as the content's age, and what this build
  can measure is the age of the last successful check: an origin answering 304 for a year is checked
  every hour while its body is a year old. Naming that "content age" would hide a dead publisher
  behind a fresh number. The body's own age is in the artifact's record, and it belongs to the route
  that reports a source.
- `dns_blocklist_passes_total{source,outcome}` - a counter, where `outcome` is `read`,
  `unchanged`, `recompiled`, `refused`, `unreachable` or `failed`.
- `dns_blocked_total{group,source}` - blocked answers, which is the counter a person
  actually watches. `group` is `default` until `06-client-groups.md`, and `source` is `entries` for
  one of the operator's own rules.

### A source that leaves the configuration

A source removed from `blocking.toml` has its body, its artifact and its attempt record
deleted by the pass that notices. It is generated state, nothing else names it, and a file
for a source nobody configured is a file somebody has to explain later.

A source that is disabled keeps all three. Disabling is how an operator turns a list off for
an afternoon, and making that a refetch punishes the source host for an operator's
experiment.

## Design

Crate `blocklist` holds the pure parts: the gates as functions over counts and sets, the
artifact encoder and decoder, and the record types. The pass itself is in `blocklist-sources`
with the HTTP client, the timer and the files, which is the split `01-blocklist-engine.md`
explains (ADR-029).

```rust
/// The content-bound half of a source's record, which travels in the artifact.
pub struct Content {
    pub id: SourceId,
    pub url: String,
    pub etag: Option<String>,
    pub modified: Option<String>,
    pub fetched_at: i64,
    pub body: Checksum,
    pub counts: Counts,
    pub rules: usize,
    pub bytes: usize,
}

/// The attempt half, which changes without the content changing.
pub struct Attempt {
    pub id: SourceId,
    pub checked_at: i64,
    pub state: State,
    /// When a pass over it last worked. What staleness is measured from, and `None` for a source
    /// that has never arrived. This field was not in the first draft, and without it one failed
    /// pass makes every source look as though it never worked.
    pub succeeded_at: Option<i64>,
    pub problem: Option<Refusal>,
    /// What could not be reached, where that is what happened. `Refusal` is about a body that
    /// arrived, so a host that is down needs its own field.
    pub unreachable: Option<String>,
    /// The body this server refused, so the same one is recognized next time.
    pub refused: Option<Checksum>,
    /// The source that already held this body, where two of them hold one list. The design
    /// promises the record names the first, and a log line alone does not keep that.
    pub duplicate_of: Option<SourceId>,
    /// The expiry the publisher declared, in minutes, beside how long until this source is read
    /// again. The number an operator reads is both.
    pub declared_expiry: Option<u32>,
    pub interval_minutes: Option<u32>,
    /// Whether the content this pass made current also reached the disk. A write that fails leaves
    /// the set current in memory and nothing on disk.
    pub stored: bool,
}

/// What the last pass over one source ended as. The four answers a pass gives.
pub enum State {
    Read,
    Unchanged,
    Refused,
    Unreachable,
}

/// Why a compiled set was not made current.
pub enum Refusal {
    TooLarge { bytes: u64, limit: u64 },
    NotAList { invalid: u32, candidates: u32, limit: u32 },
    TooFew { rules: usize, floor: usize },
    Shrank { rules: usize, before: usize, retained: u32, share: u32 },
    TooBig { bytes: usize, limit: usize },
}

/// What a pass did to one source.
pub enum Outcome {
    Updated(Content),
    Unchanged(Content),
    Refused { id: SourceId, problem: Refusal },
    Unreachable { id: SourceId, problem: String },
}
```

`Outcome` is four answers rather than a `Result`, because three of them are not errors and an
operator reads all four. Every refusal carries its numbers, so the log line and the API field
say "3 rules, and the floor is 100" rather than "refused".

```rust
/// The gates, over what a read produced and what is current.
pub fn admissible(
    counts: &Counts,
    compiled: &Compiled,
    current: Option<&Compiled>,
    limits: &Limits,
) -> Result<(), Refusal>;

/// The compiled sets the query path reads.
///
/// Keyed by the source id **and** the fingerprint of the settings it was compiled under, so
/// a revision never reads a set built for settings nobody is running.
pub struct Sources(BTreeMap<SourceKey, Arc<Compiled>>);

/// What a group names, and what the map answers to.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SourceKey {
    pub id: SourceId,
    pub inputs: Checksum,
}
```

That is what was built, and the first version of it was not. It keyed the map by the id alone
and carried the fingerprint on the compiled set, which review took apart: a pass that finishes
between a revision landing and a request arriving replaces the entry that request was going to
read, so the two sets never coexist and the request finds nothing. With both in the key they
sit side by side for the moment a change takes.

The pass narrows the map to the keys the current revision names at the **end** of a pass rather
than at the start. Narrowing first took the old set away before the new one existed, which is
the same hole from the other side. Review found both.

### Two writers, and the window between them

A request reads the policy from the published snapshot and the content from this task's own
swap, which are two loads (`06-client-groups.md`). The configuration and this map therefore have
two writers, and no lock joins them. Three windows follow, all of them short and all of them
open only while a revision changes:

- A request that loaded revision 1's policy can read the map after a pass narrowed it to
  revision 2's keys. Its key is gone, so it finds no content and the name is forwarded. That is
  the same answer as a source whose first fetch has not finished, which the design already
  accepts: a miss forwards, and `/api/health` reports the source as empty. It is a window in
  which a rule does not apply, not one in which the wrong rule applies.
- A pass checks that the configuration still names the key **and** the address it fetched, then
  stores. A revision that lands between the check and the store can move the address, and the
  content from the old address is then current under a key the new revision also names. The
  next pass replaces it, and a configuration change starts a pass at once.
- Narrowing reads the newest snapshot, so it cannot remove a key that revision names. A
  revision landing between that read and the store can re-enable a source whose set this pass
  is about to drop, and the next pass fetches it again.

The second and the third are closed by one serialization point between activating a revision and
writing this map. It is `config::Live`: `publish_after` holds a lock over the work that makes a
revision current **and** the pointer swap that records it, and `while_current` gives a writer of
something keyed to a revision that revision with the lock held. The pass holds it over the "is this
source still named" answer and the store that follows, and over the narrowing at the end of a sweep.
Nothing on the query path takes it: a query reads pointers, and a reader that waited for a writer
would put the cost of publishing on the thing being published.

The lock has to cover the activation rather than the swap alone. The query path starts answering
under a new revision inside the commit, which runs before the swap, so a lock around the swap left a
gap where the pass read the revision before while queries were already answered under the one after.
Review found it.

One thing the lock does not cover: deleting the files of a source that left. The names are decided
under the lock and the unlink happens on a blocking thread afterwards, because a filesystem call does
not belong inside a lock a revision waits on. A revision that re-adds a source in that moment loses
its stored body and artifact, which costs one fetch: the artifact is a cache and the source is due
immediately after being re-added. So the deletion reads the names again on the thread that unlinks,
which makes the window as short as it can be rather than closing it.

The first window is not one a writer's lock can close, and this file said one serialization point
fixed all three. A request reads the policy and then the map, as two lock-free loads, so a revision
can land between them whatever any writer holds. There are ways to close it, and each costs
something: one pointer for the policy and the content together, which makes every list refresh a
configuration revision; or narrowing that keeps the previous revision's keys until every request that
could hold them has finished, which needs a count of requests in flight and a second copy of the
sets. Neither is worth it for a window one narrowing wide whose cost is a miss. It stays as the
design already argued: a miss forwards, the health line reports the source as serving nothing, and no
name is answered from a set built under settings nobody is running, which is the property the key
exists for.

`admissible` is a function of its arguments and nothing else, so every gate is a unit test
with no filesystem and no server.

## Tasks

- [x] The artifact encoder and decoder, with the inputs fingerprint, the trailing checksum,
      the bounded read, and a refusal for trailing bytes. It is `blocklist::artifact`, which is
      pure: bytes in and bytes out, and `blocklist-sources` is what puts them on a disk. The
      checksum is verified before a length inside is believed, and then the shape is checked
      anyway, because a checksum says the file is one this server wrote and says nothing about a
      bug this server had. The shape checks are every offset inside the buffer, the offsets
      ascending, the last one equal to the buffer length, every entry a run of length-prefixed
      labels that ends where the entry ends, and the entries in the order a binary search needs.
      The last of those is not in the list above: a set in another order is not a crash, it is a
      name that stops being blocked, which is worse to find out about.
- [x] The three new paths in `00-project/05-storage-layout.md`, with scope, cost and secrecy
      per row.
- [x] The durable artifact write, which returns the flush error rather than warning. It is
      `store::publish`: a temporary file, a flush, a rename, and a flush of the directory whose
      failure is returned. The difference from `config::atomic::write` is beside it. For a config
      file, readers can see the rename already, so failing after it lies about what happened. Here
      the only reader is this server after a restart, and the error is what the record and the log
      carry. The pass still makes the set current in memory: a full disk is not a reason to stop
      blocking a body that was read and gated, and the cost is one fetch at the next start.
      Review argued that the pass should keep the old set instead, and that is the one finding of
      its round I did not take.
- [x] The pass in `blocklist-sources`: fetch, read, cheap gates, compile, content gates,
      publish, with an `Outcome` per source. It is `crates/blocklist-sources/src/refresh.rs`: the
      fetch, the read, the two gates that need only the counts, the compile, the four gates that
      need the compiled set, the publish that makes a set current, and the publish that writes the
      pair to disk. Only the continuity gate needs a history, which is the set that is serving. The
      declared count needs the body's own header, and the duplicate warning needs the checksums of
      the pass it is in.
- [x] `admissible`: the decoded size, the invalid share, the floor, the continuity overlap, the
      declared count and the compiled size, each with its numbers.
      Every one of the six is a setting in `blocking.toml` and a key on one source, with its row in
      `manual/configuration.md` and its prose in the shipped file. The order is the source's own
      number, then the file's, then the default for the kind of source, for all six. The kind decides
      the defaults and nothing else: a `path` source starts from a floor of one rule rather than a
      hundred, and a number at the top of the file still applies to it. The first version let a
      `path` source ignore the file's `min_rules`, and review argued that a number written at the top
      of a file and quietly ignored for one source is worse than a refusal an operator can read.
      The bounds are checked where the revision is: a percentage above a hundred is a gate nothing
      passes, a floor of no rules is not a floor, and a body of no bytes is a source that can never
      arrive. Three of the six turn their own gate off at the end of their range, and each says so
      in the manual: `min_share_percent = 0` is the way past the continuity gate for a publisher who
      rewrites their list, and the two shares at a hundred are for a file that is unusual in that one
      way. Review asked for a check on impossible combinations, such as a floor of 1000 rules under a
      compiled limit of a kilobyte. Not taken: the refusal already names the gate, the number and the
      source, so the operator reads which of their own numbers stopped the body.
      `max_source_bytes` is also the cap on the read itself, for a fetch and for a file, so a body
      past the number never lands in memory whole. The peak of a pass is a multiple of that: the body,
      the arenas the compile builds, the sorted buffers, and the artifact's own buffer. So the number
      bounds a source's body rather than the pass over it, and the ceiling is twice the default rather
      than a number anybody's machine has to hold ten times over.
      The two ceilings come from what this build can read back rather than from a round number.
      `max_source_bytes` stops at twice its default because that is what the stored-body reader
      accepts, and `max_compiled_bytes` stops at its own default because the artifact reader accepts a
      quarter more than that and the artifact holds the compiled set. Both were higher in the version
      review read, which would have written files this build then refuses to load: the cost is a fetch
      of that source at every start, and the log line for it does not say why.
      A number an operator changes is applied at once. The deadline a source waits on carries the
      numbers it was set under, so a floor somebody lowered to get past a refusal is tried while they
      are still watching rather than tomorrow. A pass that gated a body under the numbers of an older
      revision publishes nothing, the same as one whose source left the file. Both found by review.
      A body that arrives half way and is stopped at the limit gets its own refusal, `TooLargeToRead`,
      because nobody knows how big it is: the read stopped, so the number is what arrived rather than
      the size of the thing, and a compressed body can be far bigger. It carries no checksum and no
      declared expiry either, because neither exists for half a body. Found by review.
      The six gates themselves are built. They are `blocklist::gate`, which is pure, so every gate
      is a unit test with no filesystem and no server. `Limits` carries the six numbers and
      `Refusal` carries what each refusal found beside what it allows, so the record and the API
      have the numbers rather than a sentence. The continuity gate compares the rules set by set
      through one merge over two sorted arrays, so a body that replaced every name and one that
      turned every subtree rule into an exact one are both refused, and both are tested. It
      compares against the set that is **serving** rather than the one on disk, because a write
      that failed leaves an older artifact there and two bodies in a row could each keep half of it
      while sharing nothing with each other. It is skipped where nothing comparable is serving,
      which is a fresh state root, a fingerprint an operator changed, and a build whose reader
      version moved: each of those gets one pass with no continuity check, because there is nothing
      to compare against. Only the operator can cause the second and the third.
      The declared count is measured against the candidate lines rather than the rules, so a
      publisher's own duplicates do not read as a body that lost something. Two floors differ by
      kind already: a published list keeps 100 and a file in the config root keeps 1.
- [x] The header reader: the declared count, the declared expiry, the title and the version, from
      both spellings the publishers use. A header without them is not a refusal. It is
      `blocklist::header`, and it reads only the comments before the first rule: a `# Entries:`
      line further down is a comment somebody wrote, and reading one would let a body change what
      a gate compares against. The expiry is read as minutes from a number and a unit, and a unit
      this build does not know declares nothing rather than a guess. A title with a control byte in
      it is dropped, because it goes into a log line and a report. Every header of the four real
      fixtures is a test, and the count each publisher declares is the count this build reads.
- [x] The duplicate publisher warning, by body checksum. Over the sources of one pass, which is
      when every checksum is fresh, and it names the source that held the body first. The checksum
      travels on the outcome of a pass, so nothing re-reads a file to answer it.
- [x] Validators: the accepted entity tag and `Last-Modified` in the artifact, and an
      unconditional fetch where no compatible artifact exists. A record's validators are sent only
      where the URL they came from is the URL now configured, because a validator belongs to a
      resource. A stored body compiled under other settings is read again with no request, decided
      before the fetch rather than after a 304. A 304 answer ends the pass and republishes the set
      on disk, which matters where the map has no entry for that source yet. The refused body's
      checksum travels on the refusal and lands in `attempts.toml`.
- [x] The expiry rule: a declared expiry shortens this source's interval down to
      `min_refresh_minutes`, a longer one changes nothing, and `refresh_hours` on the source wins
      over both. The record carries the declared number beside the one in use.
      Each source now has its own due time rather than one interval for the whole pass, so a list
      declaring an hour is read hourly beside one declaring eight hours. The loop sleeps until the
      first source is due, computed from the deadlines themselves at the end of the sweep: a
      version that carried a number from the start of the sweep added the sweep's own work to every
      interval, so a 70-minute pass over an hourly source started again 130 minutes later. A
      deadline also carries the settings it was set under, and a source whose URL or compile
      fingerprint changed is due now: without that, fixing a typo in an address waited a day. Only
      a host that did not answer gets the half-minute retry. A body that arrived and was refused
      waits its ordinary interval, because a publisher has to change that body and asking them for
      it twice a minute is a way for one refused list to hold this server at 30-second requests. A
      refusal carries the expiry the refused body declared, so a list that says one hour is asked
      again in an hour: the fix for whatever the gate refused arrives on the publisher's cadence.
      The jitter is on the deadline only. Jittering the sleep as well gave a total of up to a fifth
      where the promise is a tenth. Five findings of the review of this slice are in this paragraph.
      `refresh_hours` and `min_refresh_minutes` are new keys in
      `blocking.toml`, with their rows in `manual/configuration.md`, and `refresh_hours` is also a
      key on a source. Zero is refused for both, because an interval of no time is a fetch in a
      loop, and the ceiling on the hours is a year. A refusal for a source's own number names the
      source. The shipped `blocking.toml` documents both settings and the per-source one, and the
      tests that hold the shipped defaults to the code now cover this file: it stopped being a file
      of entries only the moment it gained a setting.
      Live: oisd declares one hour and is read hourly, HaGeZi declares eight and is read every 480
      minutes, and the record of each carries both numbers.
- [x] `Sources` and its `ArcSwap`, separate from the policy in the published snapshot. A pass
      whose source left the configuration publishes nothing: the map is narrowed to the sources
      the revision names at the end of every pass, and a pass checks both the key and the origin
      before it publishes. It is a `BTreeMap` rather than a hash map, so `keys()` answers in one
      order and a record of a pass reads the same twice.
- [x] Start-up: load, serve, and an immediate unjittered pass with backoff for every source that
      did not load. A start publishes every artifact whose fingerprint the running revision names
      **before it binds a listener**, so a restart blocks from the first query rather than after a
      fetch of every source. The first version loaded inside the refresh task, which starts after
      the listeners: the first queries of every restart met no blocklists at all. Review found it. A pair compiled under other settings is left to the pass,
      which compiles its body again with no request. The backoff is the fixed half minute the
      retry interval already carried rather than a growing one, because a source that is down
      stays down for hours and a homelab gains nothing from the arithmetic.
- [x] `attempts.toml`: one record per source, written at the end of every pass. This task was not
      in the list, and two ticked tasks above pointed at it as though it were. Added here rather
      than left implied.
      The types are `blocklist::record`, so whoever reports them does not depend on the crate that
      fetches. `Attempt` carries when this server last asked, what happened, when a pass last
      **worked**, the gate's own refusal with its numbers, and the body a gate refused. A pass that
      failed keeps the time an earlier pass worked, because staleness is measured from that and one
      failure would otherwise make every source look as though it had never worked. A pass that
      could not reach a source keeps the body an earlier pass refused, because that is the body
      `accept` names.
      `State` is the four answers a pass gives, and `Unchanged` counts as a success: a source that
      answers 304 for a year is current, and its content is a year old.
      The file is written as soon as each source is done, not at the end of the sweep: the content
      of a source becomes current the moment its pass finishes, so a crash later in the sweep would
      leave new content beside the record of the pass before it. It is read at the start of a sweep,
      record by record, so a record this build cannot read costs that record rather than the file.
      What is refused as it is read: an id the configuration check refuses, because an id names a
      file; a file naming more sources than this server carries; two records for one source; a
      record whose fields disagree with its state; and a record dated ahead of this clock, which
      would otherwise hold staleness at zero until the wall clock caught up.
      Losing the file costs the history rather than nothing: every source reads as never checked
      until the next pass, and the checksum an `accept` would name is gone. Five findings of the
      review of this slice are in this paragraph.
- [x] The blocking line in `/api/health`, degraded while an enabled source is empty. It is
      `blocking` on the answer: `ok`, how many sources the revision names, how many are serving, and
      the ones that are not with the state of their last pass and its numbers. It reads two pointers
      the refresh task publishes rather than a file, because that endpoint needs no credentials and a
      file read per request on it is a lever anybody can pull. The record of every pass is therefore
      in memory as well as in `attempts.toml`. A source whose set compiled under settings the
      revision moved away from counts as serving nothing, which is what a request finds too.
      A record now carries the fingerprint of the settings its pass was under, and the line uses a
      record only where that matches what the source names now. Without it, a source whose `subtree`
      an operator changed read as "the last pass worked" beside "serving nothing", which is two true
      sentences that read as a contradiction. The records read from disk are published before the
      first pass of a run, and a record already in memory is kept where it is newer than the file, so
      a write that keeps failing does not make the report go backwards. Three findings of the review
      of this slice are in this paragraph.
      What review raised and I did not change: the two pointers are read a moment apart, so a source
      that publishes in that moment can read as serving nothing beside a record whose pass worked.
      One pointer for both would put a report's reader in front of the sets every query reads, and
      the query path is the authority on what a query finds. The line agrees again one sweep later.
- [x] One pass at a time, sources sequential, the compile on a blocking thread, and a manual
      refresh refused while a pass runs. The guard is `blocklist_sources::Passing`, one permit that
      the refresh task holds for a whole sweep. A refresh somebody asks for calls `try_hold` and is
      refused with 409 rather than queued: a caller who waited would hold a request open for as long
      as a sweep takes, and the honest answer is that a pass is running and it is doing what they
      asked.
      The reason for one at a time is the machine rather than the map. A pass publishes one source at
      a time and every gate holds a body to what is serving, so two sweeps would be correct and
      expensive: a sweep is a fetch and a sort per source, and two at once on a homelab is a refresh
      an operator notices in their answers. The compile is already on a blocking thread, from the
      slice that built the pass. The route that calls `try_hold` is the next task.
- [x] A changed URL: fetch at once, and keep the old content until the new content passes. One
      serialization point between activating a revision and writing the content map.
      The URL is not in the fingerprint a set is keyed by, so a changed URL leaves the old set
      serving while the new address is fetched. The deadline a source waits on carries the URL it was
      set under, so the fetch happens at once rather than at the next interval: proved live, 51
      seconds after the file changed.
      The serialization point is `config::Live`, and the pass holds it over the publish and over the
      narrowing. `publish_after` holds it over the work that makes a revision current as well as the
      swap that records it, because the query path switches inside that work. That closes the second
      and the third window above. The first is not one a writer's lock can close, and the text above
      says why and what closing it would cost. Two tests hold the property those two windows needed:
      a publish waits for a writer holding the current revision, and a writer cannot read a revision
      while another is taking effect (`crates/config/src/live.rs`). The map a store replaces is
      dropped outside the lock, because freeing the last reference to a map of compiled sets is tens
      of megabytes of work that has nothing to do with publishing. Found by review.
- [x] Delete the three files of a source the configuration no longer names, and keep them for one
      that is disabled. What is on disk decides which files are left over rather than what the
      running process has seen: a source removed while the server was stopped is in no pass's
      memory, and the first version asked memory and left those files for ever. A file whose name is
      not an id this build accepts is left alone, because it is not a file this server wrote, and
      that also leaves the temporary file of a write in flight alone. The record of a source that
      left goes with its files, at the end of a sweep as well as beside each write: a sweep where no
      source was due never entered the loop that writes one. Nothing is disabled yet, because this
      build has no switch for it.
      The directory is opened once with `O_NOFOLLOW` and every file is deleted relative to that
      descriptor (ADR-030). Deleting by path walked the path again per file, so a link where
      `blocklists` belongs pointed the deletions at another directory. A source is reported as
      forgotten only where every file of it went, because the log line otherwise claims a deletion
      that did not happen and the next pass finds the file and claims it again. Which sources are
      named is read inside the deletion rather than before it, so a revision landing while this
      waits for a thread cannot delete the files of a source an operator just added back. Four
      findings of the review of this slice are in this paragraph.
- [x] `GET /api/blocking/sources`, `POST /api/blocking/sources/{id}/refresh` and
      `POST /api/blocking/sources/{id}/accept`, with the roles above.
      The two `POST` routes are one pass over one source, and they run the same pass the sweep runs:
      `blocklist_sources::Refresher` holds what a pass needs, the refresh task takes it for the loop,
      and the API takes it for a route. Two copies of "fetch, gate, publish, record" would be two
      places to forget one of the rules.
      A refresh answers the row that source has afterwards, which is the shape the list gives, because
      a caller who asked for a refresh wants to know what it did. It is refused with 409 while a pass
      is running, and it does not move the source's own due time: a refresh somebody asks for is extra
      rather than a reschedule.
      An accept names the body it accepts, by the checksum the record shows, and the caller sends it:
      a route that took "whatever is refused now" would publish a body nobody looked at, because a
      sweep can refuse a different body between an operator reading the number and asking for it. A
      body refused now that is not the one named is a conflict that says which one it is holding.
      It passes the continuity gate and nothing else, which is what this file says two sections above.
      The first version turned four gates off, and review pointed out that the gates stop at the first
      refusal: the operator had read one of the four and would have been accepting the other three
      unread. It sends no validators and does not read the body on disk, because the body an operator
      accepted is one this server refused and never stored.
      An artifact on disk is held to the numbers this configuration uses before it is served, at a
      start and on a 304. Without that, a limit an operator lowered never reached a source whose origin
      keeps saying "your copy is current", and a pass that published under a revision that is over kept
      being served from disk. Found by review.
      A refresh that finished under a revision that is over answers a conflict rather than a row: what
      the caller asked for did not happen. A pass that takes longer than the request waits answers 202
      and carries on, because the layer above would otherwise answer its own empty 503 at thirty
      seconds while a fetch has sixty. The record a manual pass writes keeps the interval the sweep is
      using rather than a freshly computed one, and says nothing about duplicates, because that
      comparison belongs to a sweep. Six findings of the review of this slice are in this paragraph and
      the two above it.
      Live: a refresh of a current source answered `unchanged`, a refresh of a source nobody
      configured answered 404, an accept of a source the continuity gate refused published its rules,
      and an accept where nothing was refused said so.
      `GET /api/blocking/sources` is built. It answers from the two pointers the refresh task
      publishes and the running configuration, so the report itself reads no file. A row is three
      groups rather than one flat list of fields, because they answer three questions: `serving` is
      the set answering queries now, with the age of the body behind it and that body's counts;
      `last_attempt` is what the last pass did, with the gate's own numbers and the checksum of the
      refused body; and `interval_minutes` is how often the source is read. A flat row put the rules
      of one body beside the declared expiry of another, which review took apart.
      The state is `ok`, `refused` or `empty`, and `refused` is only a gate's refusal. A host that
      did not answer is `empty`: nothing was read to refuse, and the last attempt says `unreachable`.
      The role is a reader, and the kernel's word on the socket counts. That is ADR-031, appended
      here rather than borrowed from ADR-025, which says its own list of routes is the whole list.
      The answer carries the revision it was read under as its entity tag, the same as every other
      read: what is serving depends on the configuration, so a caller comparing two answers has to
      know whether the configuration moved between them.
      A row uses a record only where the record's fingerprint **and** address are the ones the source
      names now. The fingerprint leaves the URL out on purpose, so that a URL an operator corrected
      keeps the old content serving, and that makes the fingerprint alone too weak: the record was
      about another list. So `Attempt` carries the address its pass read from.
      The age of the body a source serves comes from the artifact that loaded at a start rather than
      from the record, because a pass whose write to disk failed recorded a body that never reached
      the disk and a restart then serves the older one.
      A route that would report numbers nobody is keeping current answers 503 instead: the flag the
      refresh task's watcher clears is what says which. Four findings of the review of this slice are
      in this paragraph and the two above it.
      The design listed `fetched_at` and `checked_at` as two fields, and the record only had the
      second. So `Attempt` gained `content_at`, which is when the body a source serves arrived: an
      origin answering 304 for a year is checked every hour and its body is a year old. The sketch of
      `Attempt` earlier in this file predates that field and the address.
- [x] An ADR extending ADR-025 to the two operator routes here, appended before the command
      line uses them. It is ADR-031, and it names the read as well: `reader_or_socket` on
      `GET /api/blocking/sources` is already an extension of ADR-025, which says its list of routes
      is the whole list. Review found that, and the answer is the decision rather than a quiet
      reading. The reason an operator on the machine is the right authority is that they can already
      do both offline: they own the state root, so they can delete an artifact and restart to force a
      refetch, and they can write a body into `blocklists/` by hand. What the routes add is not
      having to stop the server.
- [x] `tadoru blocklist status`, `refresh` and `accept`, through the socket where a server is
      running and under the lock where none is, with their rows in `manual/cli.md`.
      `status` prints a block per source rather than a row of columns: a row would need the widest URL
      and the longest refusal in it, and a refusal is a sentence. A refused body is printed with the
      `accept` command that takes it, so an operator copies the line rather than the checksum.
      Both paths answer from the same record. The socket gives the route's own JSON, and with nothing
      running the command reads `attempts.toml` and the artifacts itself, under the state root's lock
      so a server cannot start half way through. `blocklist-sources` exports two read-only functions
      for that (`recorded` and `stored`), which is less than exporting the store.
      The offline path reads the **generation** rather than the checkout in the config root. The
      generation is what the server runs and what the artifacts were compiled under, so a pass under
      an unapplied checkout would write an artifact the next start refuses. It also holds a stored
      artifact to the numbers this configuration uses, the same way a start does, so `status` cannot
      say `ok` about a set a start would refuse. And a record file that is there and unreadable is
      said out loud, because a command line installs no log subscriber and the operator would
      otherwise read "nothing has read it yet" about a file that is broken. Four findings of the
      review of this slice are in this paragraph.
      A row from the server has to carry an id and a state, and anything else it says is optional: a
      field this build does not know is one it ignores, and a row with neither of those two is a
      server this build cannot read rather than a source holding nothing. The date in the output is
      bounded to the years a date can have, and the byte count carries a decimal, because `2097151`
      printed as `1 MiB` understates the memory somebody is deciding about.
      An offline `refresh` or `accept` builds what one pass needs and runs the same `Refresher::one`
      the server would: the fetch, the gates, the artifact on disk and the record beside it. The
      compiled set it publishes lives as long as the command, which is what a pass with no server to
      serve it means.
      Live, both ways: a source with nothing read, a refresh that read 200 rules, a file cut to 50
      refused by the continuity gate with both numbers, an accept of the wrong checksum refused with
      the one it holds, an accept of the right one serving the 50, and the same four against a running
      server over its socket.
- [x] The five metrics, as `blocklist::telemetry`. The names are `dns_blocklist_rules`,
      `dns_blocklist_bytes`, `dns_blocklist_check_age_seconds`, `dns_blocklist_passes_total` and
      `dns_blocked_total`. The `tadoru_` prefix this file wrote is not the convention
      `01-wire-format-and-transports/09-observability-skeleton.md` set: the prefix names the domain
      rather than this program, the same way `http_requests_total` does, and every other metric here
      is `dns_`. The outcome label of a pass is the record's own word for what happened, which is six
      words rather than the four this file named, because the record grew `recompiled` and `failed`
      after it was written. The gauges are sampled every ten seconds, the same as the cache's, since
      the age of the content changes while nothing happens. A source that never worked publishes no
      age at all rather than zero: zero reads as content that just arrived. `dns_blocked_total`
      carries `group="default"` already, because a label added later breaks every graph drawn before
      it, and `source="(entries)"` for one of the operator's own rules. The brackets are what stop
      that label colliding with a list an operator calls `entries`, and a test holds them to it.
      The gauges are published for the sets the running revision names rather than for every set the
      map holds, because the map keeps a set compiled under older settings until the sweep narrows
      it, and publishing that one reports a number no query can reach.
      What review raised and I did not change: a source an operator removes keeps the last value it
      published at the endpoint until this process ends. The exporter drops a series on an idle
      timeout, and that timeout is by metric kind rather than by name, so turning it on would also
      drop the gauge for the running revision, which is written when a revision lands, and the one
      for open TCP connections, which is written when a connection opens. The health line is what
      says which sources exist, and `manual/blocking.md` says so.
- [x] A fuzz target for the artifact decoder, including files whose trailing checksum is
      right and whose lengths are wrong. Half the inputs are sealed with a correct checksum
      before they are decoded, because otherwise nothing gets past the first check and the
      fuzzer never reaches a length field. It also holds a set that loaded to what the matcher
      needs, and holds the encoder and the decoder to each other. 30.8 million runs found no
      crash, and it is in both CI fuzz matrices. Its seeds are written by the encoder:
      `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p blocklist seeds`.
- [x] `manual/blocking.md` gains the refusals: a table of the six gates with the setting behind
      each, what a refusal keeps, and the two ways past the continuity gate, which are
      `min_share_percent = 0` for a publisher who rewrites their list and `blocklist accept` for one
      body. `manual/troubleshooting.md` has the refusals an operator meets, the log line each one
      reads as, and where the record on disk is.

## Testing

- **A pass that fails changes nothing.** Serve a list, then answer 500, and assert the names
  still block and the record says unreachable.
- **An HTML error page is refused** by the invalid share, before anything is compiled.
- **An empty body is refused** by the floor, and the source keeps its rules.
- **A list that lost more than half its names is refused, and one that grew is taken.** 40
  percent retained is refused and 60 percent is taken, which is what the boundary wording
  means.
- **A body that replaced every name and kept the count is refused.** This is the case a count
  comparison passes and an overlap comparison catches.
- **The first pass on a fresh state root is not refused by continuity**, whatever the size of
  the list.
- **`accept` takes the refused content**, and the next pass compares against the new
  baseline. A wrong count in the command is refused.
- **A refused body's validators are not stored.** Refuse a body, then answer 304, and assert
  the source still serves the old content rather than treating the refused body as current.
- **A truncated artifact does not load**, and the source refetches. Cut one byte off the end.
- **An artifact whose lengths lie is refused** before it allocates from them.
- **An artifact from another format version, or with another inputs fingerprint, is not
  served**, and the body on disk is compiled again with no fetch.
- **A body kept on disk survives a reader change.** Bump the compiler version and assert the
  set is rebuilt with no network request.
- **A changed URL keeps blocking.** Change the URL to one that fails, and assert the old
  content still blocks and the record says the new URL was refused.
- **The query path answers throughout a pass.** Run a pass over a large generated list while
  asking questions, and assert every answer arrives and none of them is half of a set.
- **A restart during a pass serves the old set or the new one.** Stop the process between the
  artifact write and the swap, and assert the loaded set is whole either way.
- **A source that did not load is fetched at once**, rather than at the next interval, and a
  failure backs off rather than spinning.
- **A source removed from the configuration loses its three files**, and a disabled one keeps
  them.
- **304 costs one request and no compile**, which the counters show.
- **Two sources with one body warn once**, and both still work.
- **A body cut in half is refused**, by the declared count, with both numbers in the message.
  Take a real fixture, cut it, and leave the header alone.
- **A body with no declared count is not refused** by that gate, and the record says the
  publisher declared nothing.
- **A declared expiry of eight hours shortens a daily interval**, and a declared expiry of a
  week does not lengthen it. A declared five minutes lands on the floor rather than below it.
- **The record carries the publisher's title and version**, read from the fixture's header.
- **The record reads back over the API and from the command line**, with the same numbers in
  both.
- **A refused source is visible in `/api/health` and in the metrics**, without reading the
  log.
- **A manual refresh during a pass is refused**, and says a pass is running.
- **A source recompiles with no fetch after its settings change.** Change `subtree`, and
  assert the set is rebuilt from the stored body and that no request went out.
- **A set compiled under older settings is not served.** Change `subtree`, and assert the
  source is empty until the pass finishes rather than answering from the old set.

## References

- `01-blocklist-engine.md` - the fetch, the reader, the compiled shape, the crate split, and
  the settings this feature adds to.
- `04-blocking-responses.md` - what a blocked name is answered with.
- `06-client-groups.md` - which sources a group names, and why the sets are shared.
- `03-config-store-and-api/07-hot-reload.md` - the published snapshot the policy travels in.
- `03-config-store-and-api/09-http-api.md` - `/api/blocking`, the resource these routes sit
  under.
- `03-config-store-and-api/14-backup-restore.md` - why a compiled list is not in the archive.
- `00-project/05-storage-layout.md` - the rows this feature adds, and the cost of losing each
  file.
- `00-project/02-decisions.md` - ADR-013 (build beside what is running, then swap), ADR-022
  (what a store is for), ADR-025 (the command line reaching a running server).
