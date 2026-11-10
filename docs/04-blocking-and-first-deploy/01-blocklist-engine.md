# Blocklist Engine

Tracked in [#32](https://github.com/bitcldr/tadoru/issues/32).

## What

A source is a list of names somebody decided to block, published at a URL or kept as a
file. This feature reads the sources named in `blocking.toml` and compiles each one into a
set the query path tests a name against. It also carries the manual entries an operator
writes by hand: names to block that no list holds, and names to allow that a list blocks
wrongly.

The set answers one question per request. Is this name blocked, and by which rule. What
the server answers instead of the real address is `04-blocking-responses.md`. Which set
applies to which client is `06-client-groups.md`.

## Why

This is the feature Tadoru exists to replace a common blocker with. A homelab DNS server that
does not block advertising is a resolver, and the reason people run one at home is the
blocking.

The hard part is not the test. It is everything around it. A list is a megabyte of text
from a host that goes down. Its format is one of three. It grows by a hundred thousand
names in a week. And an operator needs to know why a name they wanted was blocked. A
simple version reads the file into a hash set at start, and it is wrong in four ways. It
blocks nothing after a failed fetch, it cannot say which list matched, it holds the
strings twice, and it stops answering while it reloads.

## Spec

No RFC. The formats below are conventions, and each one is what a widely used list already
publishes.

### A source is a URL or a file

```toml
[[source]]
id = "hagezi-pro"
url = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/pro-onlydomains.txt"

[[source]]
id = "oisd-small"
url = "https://small.oisd.nl/domainswild2"

[[source]]
id = "ours"
path = "blocklists/ours.txt"
```

A source names one or the other. A `path` is relative to the config root, and it goes
through the same checks a configuration file does: no escape from the root, and no
symbolic link anywhere along it. Phase 03 left both checks for the first setting that
names a path, and this is that setting
(`03-config-store-and-api/02-config-files.md`).

Those checks run where the generation is checked, and the body is read later on the timer. So
the reader checks the path again when it opens the file, and the task below says so. A link
made between the two is the case that needs it. What neither check sees is a hard link inside
the root to a file outside it: nothing cheap tells one from an ordinary file, and making one
needs the write access that would let somebody edit the list itself.

A file source is read on the same timer as a URL source. Its modification time and size
take the place of the entity tag, so a file that has not changed costs a `stat` call. Since
11.02 task 12, a pass reads the list file from the generation of its revision rather than from
the config root, and records no size and time: the revision and the blake3 of the body name
the file (`11-console-parity/02-allow-and-block-lists.md`).

### One name per line, and the line decides its form

A line is classified on its own rather than by the file it is in. Real lists mix the
forms, and a file with one hosts line in it is not a hosts file to everybody who publishes
one.

| Line                        | Form     | Means                                   |
| --------------------------- | -------- | --------------------------------------- |
| `0.0.0.0 ads.example.com`   | hosts    | Block `ads.example.com`                 |
| `127.0.0.1 ads.example.com` | hosts    | The same. The address is ignored        |
| `ads.example.com`           | domains  | Block `ads.example.com`                 |
| `*.ads.example.com`         | wildcard | Block it and every name under it        |
| `# a comment`               | ignored  | Also `!`, which ABP lists use           |
| `[Adblock Plus]`            | ignored  | A header line in square brackets        |
| an empty line               | ignored  |                                         |

A leading `*.` is a rule about the name and everything under it, which is what the
publishers of these lists call a wildcard. It compiles into the subtree set whatever the
source's `subtree` setting says, because the line says so itself.

Two forms are counted as unsupported and read by later features. Every Adblock Plus
construct belongs to `03-abp-syntax.md`, including the `||name^` and `@@||name^` rules that
OISD publishes by default. The dnsmasq form `local=/ads.example.com/` belongs to nothing
yet. Its count is how an operator finds out that a dnsmasq file is the wrong one to point
at this server. Counting is the point: a line that is silently dropped is a rule an
operator believes is working.

A hosts line pointing at anything other than `0.0.0.0`, `127.0.0.1` or `::1` is counted as
ignored rather than read. Such a line is a real mapping in somebody's hosts file, and
treating it as a block turns a local name into a refusal.

A line is bytes rather than text. A list from the internet holds whatever bytes its
publisher wrote. So the reader takes `&[u8]`, and a line that is not UTF-8 is counted as
invalid. Reading it lossily first turns a broken byte into a question mark and then into
a name nobody published.

A line longer than 1024 bytes is invalid without being read. A rule of that length is not
a name, and the limit stops one line from holding a megabyte.

### The lists this has to consume

These are the files an operator points this server at, and they are what the reader is
built against. The two names in the last column are what each publisher calls the form.

| List                                                                   | Form           | Read by      |
| ---------------------------------------------------------------------- | -------------- | ------------ |
| `.../hagezi/dns-blocklists@latest/wildcard/pro-onlydomains.txt`         | plain domains  | this feature |
| `.../hagezi/dns-blocklists@latest/wildcard/pro.plus-onlydomains.txt`    | plain domains  | this feature |
| `.../hagezi/dns-blocklists@latest/wildcard/pro.txt`                     | `*.name`       | this feature |
| `https://small.oisd.nl/domainswild2`                                    | plain domains  | this feature |
| `https://small.oisd.nl/domainswild`                                     | `*.name`       | this feature |
| `.../hagezi/dns-blocklists@latest/adblock/pro.txt`                      | Adblock Plus   | `03-abp-syntax.md` |
| `https://small.oisd.nl/`                                                | Adblock Plus   | `03-abp-syntax.md` |
| `.../hagezi/dns-blocklists@latest/dnsmasq/pro.txt`                      | `local=/name/` | nothing yet  |

Hagezi calls the plain-domain files "Wildcard Domains" and names the reference server among the
servers that consume them, which is the same shape this feature reads. The publishers say
what those files mean in their own headers, and both say it the same way. OISD writes it
out. An entry for `example.com` blocks `example.com` and `subdomain.example.com`. It does
not block `thiseexample.com`. That is the label boundary the matcher section below
enforces, and the test list at the end uses their example.

So a plain-domain list from either publisher wants `subtree = true`, which is the default.
A hosts-format file from somewhere else usually wants the same. An operator who means the
exact name and nothing under it writes `subtree = false`.

The headers carry three facts worth reading. Both publishers declare how many entries the
file holds, `# Number of entries: 223220` in Hagezi and `# Entries: 56081` in OISD. Both
declare an expiry, `# Expires: 8 hours` and `# Expires: 1 hours`. Hagezi also carries a
version, `# Version: 2026.0914.0815.27`. `02-atomic-list-compilation.md` says what is done with those
three. It compares the count, shortens the interval, and puts the version in the record an
operator reads.

Every rule in both files the maintainer named passes the name rules below. That is measured
rather than assumed. `wildcard/pro-onlydomains.txt` gives 223,220 names and
`wildcard/pro.plus-onlydomains.txt` gives 247,313, with nothing refused for a character, a
length or a label. Both counts are the number the publisher declares in the header. And
`wildcard/pro.txt`, the same list in the `*.name` form, gives the same set of rules as its
plain sibling.

The largest list on offer is Hagezi's threat-intelligence feed. It holds about 2.4 million
entries, which is roughly 46 megabytes of text. That number sets the byte limits in
`02-atomic-list-compilation.md`, rather than a round number somebody liked.

### What a name has to be

A name from a source is accepted where it is a name this server can look up.

- 253 bytes at most, and 63 bytes per label.
- Letters, digits, hyphen, and `_`. A name with anything else in it is counted as invalid.
  `_dmarc.example.com` is a real name, so `_` belongs in that list.
- ASCII only. A source line holding a name outside ASCII is counted as invalid, and the
  count says so. Turning such a name into the A-label form is IDNA (Internationalized
  Domain Names in Applications,
  [RFC 5890](https://datatracker.ietf.org/doc/html/rfc5890)), which this phase does not
  carry. The widely used lists publish the A-label form already.
- Lower case, with a trailing dot removed. Both are normalizations rather than rules. A
  source writing `Ads.Example.COM.` means the same name.
- `localhost`, `localhost.localdomain`, `local` and `broadcasthost` are ignored. Every
  hosts-format list starts with those, and they are the machine's own names.

Nothing here refuses a name for being short. `com` in a list is a rule that blocks every
commercial domain, and an operator who writes that means it. The count of accepted names
is what tells them what they did.

### The counts, and what each one is of

A pass over a source produces seven numbers, and `02-atomic-list-compilation.md` decides
what they mean for the content.

| Count         | Counts                                                        |
| ------------- | ------------------------------------------------------------- |
| `lines`       | Lines in the body                                             |
| `candidates`  | What was meant to be a rule: everything but the ignored        |
| `rules`       | Unique names accepted, after normalization and de-duplication  |
| `duplicates`  | Accepted lines whose name was already there                   |
| `ignored`     | Comments, blank lines, and the names above                    |
| `unsupported` | Lines this build does not read, which is ABP today            |
| `invalid`     | Lines that look like a rule and are not a usable name          |

`rules` is the number an operator compares against the list's own published count.
De-duplication happens before it, because a list holding one name twice does not hold two
rules.

`candidates` is counted per rule rather than per line, and so is everything beside it. A hosts
line of one address and three names is one line and three candidates, because it is three
rules somebody wrote. The invalid share divides one of these by another
(`02-atomic-list-compilation.md`), so both have to count the same thing: counting candidates
per line made a hosts line with one bad name in it read as 200 percent invalid. Found by
review, twice.

### The matcher: reversed labels, length-prefixed, in one buffer

A compiled set is one byte buffer and one array of offsets into it. Each entry is the name
with its labels reversed, and every label written with its length in front of it.

`ads.example.com` is stored as `\x03com\x07example\x03ads`.

The entries are written into the buffer in sorted order, and the offset array carries one
extra value holding the buffer length. So entry `i` is the bytes from `offsets[i]` to
`offsets[i + 1]`, and no entry needs a terminator or a length of its own.

Length-prefixed labels rather than dots between them, because a DNS label is bytes and a
dot is one of the bytes it can hold. A name written `a\.b.example.com` in a zone file is
one label `a.b`. Joining labels with dots makes it the same bytes as two labels `a` and
`b`. With the length in front, those two differ at their first byte, and a byte
comparison is a label comparison. Review found this, and it also found the two below.

A lookup reverses the query name the same way and lower-cases each ASCII letter as it
goes. A DNS name is case-insensitive, and the entries are lower case. Then it does one
binary search per question it is asking.

- **The exact set** answers one search of the whole reversed name.
- **The subtree set** answers one search per ancestor, from the whole name down to the
  first label: `\x03com\x07example\x03ads`, then `\x03com\x07example`, then `\x03com`. A
  name has at most 127 labels and in practice four, so this is a handful of searches.

A single search cannot answer the subtree question. Take a set holding
`\x03com\x07example\x03ads` and `\x03com\x07example\x03ads\x03aaa`. A query for
`zzz.ads.example.com` sorts after both, so the entry beside it is the second one, which
is not an ancestor. Searching each ancestor asks a question every entry answers exactly.
Review found that. The defect it caught ships as "some subdomains are not blocked".

Four sets rather than two, because an exception carries the same two shapes a block does:
`block_exact`, `block_subtree`, `allow_exact`, `allow_subtree`.

### Why this shape, and what has to prove it

The reasoning for a sorted buffer over a hash set:

- One allocation per set rather than one per name. Two million `String` values cost their
  bytes again in pointers and capacity.
- The subtree question is a prefix question, and a sorted buffer answers it. A hash set
  answers it with one lookup per ancestor as well, so the two are level there.
- The entries are the names. A set of 64-bit hashes is smaller. If two names collide, it
  blocks a name nobody listed, and nobody can explain that answer.

The honest comparison, which review is right to insist on: a hash table can hold offsets
into the same buffer and compare the full bytes on a hit. That has no collision problem
and no allocation per name either. It costs a table beside the buffer, and it answers
one probe rather than about 21 comparisons.

That comparison is measured now, against Hagezi's own pro list of 223,220 names, and
`docs/99-reference/benchmarks.md` holds the numbers and the three runs behind them. The table
wins every lookup: 14.4 nanoseconds against 31.1 for a miss, and 37.2 against 211 for a
subtree walk. The buffer costs 23.1 bytes per name and the table 40.6.

The sorted buffer stays, because the speed the table buys does not reach the server and the
memory it costs does. A whole `decide` over three sources, measured rather than estimated, is
371 nanoseconds per query with the buffer, which is 3.7 percent of one core at 100,000
queries per second, or 0.46 percent of an eight-core machine. A table `decide` was not built,
and the per-lookup ratios put it near a quarter of that. Either way the blocking test is a
fraction of a core. Against that, the threat-intelligence feed of 2.4 million names costs
about 55 megabytes as a buffer and about 97 with a table beside it, and this server runs on a
Raspberry Pi. A table is also built rather than loaded: the artifact is the buffer, so every
start and every refresh would hash every name again.

The cost of the sorted buffer is measured rather than estimated. Hagezi's pro list of
223,220 names gives 5.16 megabytes for the buffer and its offsets together, which is 23.1
bytes per name (`docs/99-reference/benchmarks.md`). So a list of two million names costs
about 46 megabytes, and the 2.4 million of the threat-intelligence feed costs about 55.
`02-atomic-list-compilation.md` bounds it, refuses a source that will not fit, and reports
the total.

Offsets are `u32`, so one set holds under 4 gigabytes of names. A gate refuses a source
before that, rather than the type failing quietly at the edge.

### Where the test happens in a request

The pipeline already refuses a request it cannot answer before it routes one: an EDNS
version it does not implement, a question count other than one, and an opcode or class
it does not serve. Those are in `route` in `crates/pipeline/src/lib.rs`. The blocking
test goes after those and before the cache lookup. A blocked answer to a dynamic update
or to a two-question message is a protocol error dressed as policy.

Two things follow from testing before the cache.

A blocked name never reaches an upstream. That is the privacy half of blocking. With the
test after the cache, the first query for every blocked name still tells a stranger's
resolver what somebody's television asks for.

The cache stays policy-neutral, so ADR-004 holds. A blocking decision is not cached and
does not change the cache key. One cached answer serves the trusted group, and the kids
group never sees it, because the test happens before the lookup.

### Precedence: an allow entry cancels what it is scoped to

Two kinds of allow entry, and they cancel different things.

The operator's own allow entries are global. They cancel every block, from every source.
An operator who writes one looked at the name and decided. A source marked `exceptions =
"global"` is treated the same way.

A source's own allow entries cancel that source only. An Adblock-style publisher ships
thousands of `@@` rules, and a global exception from one publisher quietly turns off a
malware list somebody else maintains. So `exceptions = "source"` is the default, and review
found both this and the ordering below.

Per request, in short:

1. Every allow entry that is not scoped to one source. A hit here ends the test, and the
   query is answered normally.
2. Each source the group uses, in the order the configuration names them. A source answers
   for itself: its own allow entries cancel its own block entries, and nothing else.

A source with global exceptions has its allow rules read once rather than twice. The walk reads
them to answer step 1, and then it asks that source for a block rule rather than for a decision:
asking for a decision reads the allow rules again. Both sets are sorted and searched by bisection,
so the second search is cheap and not free, and it happened for every query. Found by review.

`06-client-groups.md` holds the order in full, with the disable switch, the bypass list, a
group's own entries and the patterns of `07-regex-rules.md` in their places. One order in one
file, because two files with two orders is how they come apart.

So a name blocked by a malware list and allowed by an advertising list is still blocked. A
name allowed by the operator is answered whatever any list says.

The decision is three answers rather than an `Option`. A per-source loop that returns a
block on the first hit cannot honor an allow rule in a later source. A loop that returns
nothing cannot tell "allowed here" from "not listed here":

```rust
pub enum Decision {
    Allowed(Matched),
    Blocked(Matched),
    Unlisted,
}
```

### The sets are shared, and a group names ids

A group names the sources it uses by id. The compiled sets live in one map from source
id to `Arc<Compiled>`, which the refresh task owns and `02-atomic-list-compilation.md`
describes. Nothing merges the sets per group. A merged set per group holds the big list
once per group. A home network with a kids group and a trusted group then pays for it
twice.

What that costs is one search per selected source rather than one search over a merged set.
That is the trade a benchmark has to measure, beside the matcher choice above. A compact
per-group index is the alternative where the measurement says so.

A compiled set depends on the source's own settings as well as on its body: the format,
the `subtree` rule, the `exceptions` scope, and the normalization this file defines. So
a revision that changes one of those changes what the compiled set has to be.
`02-atomic-list-compilation.md` says how a request reads only content compiled under the
settings its own revision names.

### The manual entries are configuration, and they compile before a revision is current

`blocking.toml` is a configuration file. So an operator's own entries go through the
write path like every other change (ADR-005), and each one is a revision with an audit
row.

```toml
# Names this operator blocks whatever the lists say.
[[block]]
name = "ads.example.net"
note = "the smart television"

# Names this operator allows whatever the lists say.
[[allow]]
name = "clicks.example.com"
note = "the shop we buy from sends order mail through this"
```

The manual entries compile into their own sets while the generation is checked, and they
reach the pipeline inside the published snapshot
(`03-config-store-and-api/07-hot-reload.md`). Two reasons. A revision that is current
has to be one the server can serve. A set that fails to build therefore fails the
revision rather than arriving later. And a manual entry that arrives by a separate path
can be from one revision while the rest of the policy is from another.

The number of manual entries is bounded, and so is the size of `blocking.toml`. Phase 03
left both bounds for this phase, because a blocklist is the first file with thousands of
entries in it (`03-config-store-and-api/02-config-files.md`). An import of a blocker allow
list is what reaches the bound, and the refusal names the count and the limit.

A source `id` names three things: the files its content is written to, the `block_list`
column of a blocked query's log row, and the source in every report. So it is checked like
a name and not like a string. Lower case letters, digits and hyphens, 40 bytes at most,
and unique in the file. Without that check a source called `../../etc` decides where a
file is written. No word is reserved. A blocked query's log row says in its own column
what kind of rule matched (`06-client-groups.md`), so a source called `manual` or `regex`
is a source like any other.

Reusing an `id` for a different list makes the old log rows ambiguous, because a row names
the id and not the list. `02-atomic-list-compilation.md` says what a changed URL does, and
the answer for a different list is a new id.

A `note` is for the person reading the file in a year. Nothing reads it, and it goes in the
audit row of the change that added it.

### Import and export, so a list of names is a file again

An operator arriving from a common blocker has a list of allowed names. Typing them into TOML is not
a migration.

```bash
# Read a plain list of names into the manual entries, as one revision.
tadoru blocklist import allow ./allowlist.txt

# Write them back out, one name per line, sorted.
tadoru blocklist export allow > allowlist.txt
```

An import is one command through the write path rather than a file the CLI edits. It reads
the names and checks each one by the rules above. If any line is not a name, it refuses the
whole file. All or nothing, because half an allow list is worse than none: the operator
believes the file landed.

What was built, with three decisions this file did not name:

- One payload rather than a `Batch`. An import changes one file, and a batch of one is a
  wrapper around nothing. It is `ReplaceFile`, or `CreateFile` where the configuration holds
  no `blocking.toml` yet, which is the common case: blocking is optional, so an import is
  often the first thing that writes the file. The first version sent `ReplaceFile` always and
  failed on a fresh installation.
- An import adds. It never takes a name away, so running the same file twice makes one
  revision and then none, which is what a deployment script needs. Removing a name is an
  edit of the file.
- The base is the file in the config root, and an import refuses where that file is not what
  the configuration holds. The two disagree after an edit nobody applied, and after a
  projection that failed, and this command cannot tell those apart: building on the wrong one
  takes away either the operator's edit or the running configuration's sources. So it names
  the revision and says to apply the file first. The first version read the generation with no
  check and wrote a file holding nothing but the imported names, which took the sources away.
  Review found the stale-checkout half of it.

The text is built with `toml_edit`, so an import leaves the comments, the layout and the
sources somebody wrote. Both ways TOML writes a list are read and kept: `[[allow]]` tables and
an `allow = [{ name = "..." }]` array. Writing tables over an inline array threw the inline
entries away, which review found.

Three more rules the input needs, all found by review. The read is bounded by what one
configuration file holds, because the result has to fit in one and `/dev/zero` does not end.
A file is read before the lock is taken and standard input after it: a pipe cannot be rewound,
and a file can be read again, so holding the lock while a slow file arrives only keeps the
server from starting. And a line is read as bytes through `read_each`, so a line that is not
text is a line with a number rather than a file that refused before it was read, and a hosts
line of several names imports all of them rather than the first.

An export writes the manual entries only. The names inside a source belong to the source.
Exporting two million of them makes a copy of somebody's list with the provenance stripped
off. It reads the same file an import adds to, so it needs no lock and works while the server
runs. A `note` is written as a comment above its name: it goes out where a reader sees it, and
a comment does not come back in.

Neither command reaches a running server. No API route serves `blocking.toml`, so the socket
cannot carry an import, and the refusal says to stop the server rather than naming a route
that does not exist.

### Fetching, and the limits on it

A URL source is fetched over HTTPS with hyper and rustls. That is the stack ADR-001
names, and the one the encrypted transports use in phase 08. The rules:

- Only `https`, and a `path` for a local file. A plain `http` source is refused with a
  message saying why, because a blocklist over plain HTTP is a list anybody on the path can
  edit.
- A redirect names an address on the public internet or the fetch ends. The URL an operator
  wrote is theirs, and a list on a machine in the house is a normal thing to name, so nothing
  refuses that. A redirect belongs to the publisher, and a request into this network with no
  reply anybody outside can read is the shape of a scan. The host is resolved before the
  connection and every address it gave is held to the rule, so a name that answers with a
  public address and a private one is refused rather than raced. Loopback, the private ranges,
  link-local, the shared provider range, multicast and the reserved ranges are all refused, in
  both families, and an IPv4 address written as an IPv6 one is read as what it is.
- The trust roots are the platform's own store. A homelab often has a proxy with a private
  root, and a server carrying its own root list cannot see it.
- At most three redirects, and only to `https`. A redirect to `http` ends the fetch.
- `Accept-Encoding: gzip`, and the byte limit applies to the **decoded** stream. A
  compressed body that expands past the limit is refused while it is being read. Without
  that, a 2 megabyte body fills memory with a gigabyte of names.
- One byte past the limit is read, so a body exactly at the limit is accepted, and one over
  it is refused with the difference known.
- `fetch_timeout_seconds` bounds the whole request. The interval carries jitter of up to a
  tenth of itself, because every Tadoru fetching one list at midnight is a bill somebody
  else pays.

The interval, the retries and what happens to the bytes afterwards are
`02-atomic-list-compilation.md`.

## Design

Two crates, and the split is the dependency rule rather than a preference.

```
core -> blocklist -> pipeline
        blocklist -> blocklist-sources <- config
```

`blocklist` is a pure crate. It holds the checked types, the line reader, the compiler, the
matcher, the compiled sets, the gates as functions over counts, and the encoding of the
compiled artifact. No HTTP, no filesystem, no timer, and no async. It never panics on input,
the same rule `dns-proto` follows, and its line reader is a fuzz target.

`blocklist-sources` is the impure half: the HTTPS client, the file reader, the refresh timer
and the pointer swap. It depends on `blocklist` and on `config`, and nothing on the query path
depends on it. That keeps HTTP and the filesystem out of the crate `pipeline` depends on.
Review was right that "they change together" is not a reason to put a socket in the request
path's dependencies.

The first version of this file put that half in the binary crate, and the first version of the
code did. The maintainer asked why, and the answer is that the binary is wiring and 1,600 lines
of fetch and refresh is not (ADR-029). One crate for both halves is not the alternative: the
task reads a checked source out of `config`, and `config` reads the checked types out of
`blocklist`, so merging them is a cycle. A cargo feature is not either, because features unify
across this workspace and `cargo test` would then build the impure crate for `pipeline`'s own
tests.

The binary wires them. It makes the pointer, hands one end to `pipeline` and the other to the
task, and spawns the task beside the configuration watcher.

`config` turns the raw TOML of `blocking.toml` into the checked types of `blocklist`
while it checks a generation. So a bad source id is a refused revision rather than a
value the refresh task defends against. The pipeline holds types that are already right.

```rust
/// Four sets of names, and nothing about where they came from.
///
/// A source has one of these, and so does a group's own list of entries
/// (`06-client-groups.md`). Keeping the sets apart from the identity is what lets a group
/// hold entries without pretending to be a source. Found by review.
pub struct Rules {
    block_exact: Names,
    block_subtree: Names,
    allow_exact: Names,
    allow_subtree: Names,
}

/// One compiled source, shared by every group that uses it.
pub struct Compiled {
    pub id: SourceId,
    pub rules: Rules,
    pub scope: Exceptions,
    pub counts: Counts,
}

/// Names with reversed, length-prefixed labels, in one buffer, sorted.
struct Names {
    buffer: Box<[u8]>,
    /// One more than the number of entries. The last is the buffer length.
    offsets: Box<[u32]>,
}

impl Compiled {
    /// What this source says about the name.
    pub fn decide(&self, key: &Key) -> Decision<'_>;
}

/// A query name reversed once per request, on the stack.
pub struct Key([u8; Name::MAX_ENCODED], usize);
```

`Key` is built once per request and passed to every set, so a group with five sources
reverses the name once. A name is 253 bytes at most, so it lives on the stack and the query
path allocates nothing.

`Name::MAX_ENCODED` is 254, which is the text limit plus one. Encoding takes the dots out
and puts one length byte per label in, whatever the labels are. The first draft of this file
called it `MAX_WIRE`, which is the wire form of a name and carries a root byte this
encoding does not.

```rust
/// One line in, one answer out.
pub enum Line {
    Block { name: Name, subtree: bool },
    Allow { name: Name, subtree: bool },
    Ignored,
    Unsupported,
    Invalid(Invalid),
}

/// What a source says about reading its own body.
pub struct Reading {
    pub format: Format,
    /// Whether a plain name means that name and every name under it.
    pub subtree: bool,
}

pub fn read_line(line: &[u8], reading: Reading) -> Line;
```

Five answers rather than a `Result`, because three of them are not errors and an operator
reads all six counts.

Two changes from the first draft of this file, both found while writing the reader.

`read_line` takes the `subtree` setting as well as the format, in one `Reading` value. A
plain name does not say what it covers, so the source's setting is what decides, and the
reader is where that decision belongs. Returning "a plain name" and resolving it in the
caller puts one rule in two places.

`Invalid` carries the reason. The reader turns it into a count, and `tadoru blocklist
import` turns it into a message about one line, which needs the reason. It says whether the
line was too long, held fields nothing can read as one rule, or held a name with something
wrong in it.

Three types do the work between a body and a set:

```rust
/// A body on its way to four sets.
pub struct Compiler { /* four `Building` values, the counts, the `Reading` */ }

impl Compiler {
    pub fn read_body(&mut self, body: &[u8]) -> Result<(), BlocklistError>;
    pub fn read(&mut self, line: &[u8]) -> Result<(), BlocklistError>;
    /// A line somebody else read: an operator's own entry, or `03-abp-syntax.md`.
    pub fn add(&mut self, line: Line) -> Result<(), BlocklistError>;
    pub fn finish(self) -> (Rules, Counts);
}

/// Names on their way into one set: one arena, and where each name ends in it.
pub struct Building { /* ... */ }
```

`Building` appends into one arena rather than allocating per name, and sorts at the end. A
body of two million lines is two million pushes and four sorts. `finish` is where `rules`
and `duplicates` are known, because de-duplication happens when a set is sorted.

`Names::find` returns the position rather than a `bool`, and `holds` is written over it. A
hit is reported to an operator and the report names the rule, so the search that answers is
the search that finds the bytes.

`Matched` borrows the rule out of the set it was found in, rather than copying it:

```rust
/// Which rule answered, and where it came from.
pub struct Matched<'a> {
    /// The source holding the rule, or `None` for a set that is not a source.
    pub id: Option<&'a SourceId>,
    pub name: &'a [u8],
    pub subtree: bool,
}
```

The set lives behind an `Arc` for the whole request, so a borrow costs nothing and a blocked
request allocates only where it prints the rule for the log row.

## Tasks

- [x] The `blocklist` crate, pure, with its `description`, and the crate map row in
      `00-project/01-architecture.md`.
- [x] `read_line` over `&[u8]` for the hosts, domains and `*.name` forms, with the five
      answers. A `*.name` line is a subtree rule whatever the source's `subtree` setting
      says. A line in square brackets is ignored. ABP and dnsmasq lines are counted as
      unsupported, and ABP arrives with `03-abp-syntax.md`.
- [x] Name rules and normalization: length, characters, ASCII, case, the trailing dot, and
      the names every hosts file starts with.
- [x] The counts, with `rules` counted after de-duplication and `duplicates` beside it.
- [x] `Names`: reversed length-prefixed labels, sorted, one buffer, offsets with the
      sentinel. The `u32` bound stated and enforced.
- [x] `Compiled::decide`: the exact search, the ancestor searches, and the four sets. The
      `Key` lower-cases the query name as it reverses it, because a DNS name is
      case-insensitive.
- [x] `Decision` with three answers, and the group evaluation that runs every allow set
      before any block set.
- [x] `Exceptions`, so a source's own allow rules stay in that source unless the
      configuration makes them global.
- [x] A benchmark of the sorted buffer against a hash table over the same buffer, on a real
      list, with the numbers in `docs/99-reference/benchmarks.md`. The hash table lost, and
      the paragraphs above say why a structure that wins every lookup is not the one that
      ships. `crates/blocklist/benches/matcher.rs` reads a real list where
      `TADORU_BENCH_LIST` names one.
- [x] `blocking.toml` in `config`: sources with `url` or `path`, `subtree`, `exceptions`,
      the manual entries, and the `id` rules. Every setting arrives with its row in
      `manual/configuration.md`, which a test holds it to. The file is optional, so a
      generation written before it existed still starts.
- [x] The path checks phase 03 deferred: no escape from the config root, and no symbolic
      link, for a `path` source. Both, because a link inside the root can point anywhere, so
      the shape of a path proves nothing by itself. Every step is checked rather than the
      last one, and a file that is not there yet is a fetch that fails later rather than a
      revision nobody can commit.
- [x] The bounds phase 03 deferred: the size of a configuration file and the number of
      entries in a list, with the refusal naming both numbers. One file holds 4 mebibytes,
      one file names 64 sources, and each of the two entry lists holds 10,000.
- [x] Compile the manual entries while the generation is checked, and carry them in the
      published snapshot. `Snapshot::new` takes them, so a revision cannot be published with
      blocking that is silently the default.
- [x] The blocking test in `pipeline`, after the protocol checks and before the cache, with
      the log row carrying `block_list` and `block_rule`. The row also carries `block_group` as
      `default`, and `block_rule` follows `store_names`: a server told not to store the name
      asked for must not store the name that matched it.
- [x] The HTTPS client: TLS through rustls with the platform trust store, https only, three
      redirects at most, gzip with the limit on the decoded stream, and the timeout. It is
      `crates/blocklist-sources/src/fetch.rs`, tested against a local TLS server with a certificate
      the test generates, so the handshake in the tests is a real one. The gzip limit is fed in
      one kilobyte pieces and the decoded bytes are counted after each: gzip allows about 1032
      to 1, so the limit can be passed by about a megabyte before the read stops, and that is
      the bound rather than one byte.
- [x] Two hardenings review found in that client, both done. A redirect now has to name a
      public address: the first URL is the operator's own, and a redirect is the publisher's, so
      following one into the house makes this server a scanner somebody else drives. The name is
      resolved before the connection and every address it gave is held to the rule, so a name
      answering with one public address and one private one is refused rather than raced. And a
      `path` source is opened one component at a time with `O_NOFOLLOW`, each relative to the
      directory the last step opened, so no step is resolved twice and the check-then-open race
      is gone. That needed `openat`, which `std` does not expose, so it needed a dependency:
      ADR-030. Three limits stay, all of them stated beside the walk: the config root's own path
      is resolved once per pass, a hard link inside the root reads the file it names, and a mount
      under the root points the walk at what was mounted. The hard link has a test. The other two
      are a change above the root or a mount, and a test cannot make either without being the
      thing it is testing.
- [x] A `path` source read on the same timer. It opens the path again as it reads: the check in
      `config` runs when the revision is made, and a symbolic link can arrive after that. Every
      step is opened with `O_NOFOLLOW`, relative to the directory the step before it opened, so
      a link at any step stops the read and nothing is resolved twice (the task above, and
      ADR-030). The last step also asks for no waiting, so a named pipe is refused rather than
      held open for a writer that never comes. The read is on a blocking thread, so a 46 megabyte
      file does not stall the queries that thread was going to answer. Tests make a link after
      the revision, name a pipe, name a path through the directory it is already in, and read a
      published list off disk through a whole pass. (The size and the modification time as
      validators in place of the entity tag wait for the artifact in
      `02-atomic-list-compilation.md`, which is where a validator is kept.)
- [x] `tadoru blocklist import` and `export` for the manual entries, all or nothing,
      through the write path, with their rows in `manual/cli.md`. Every format the reader takes
      is imported: a plain name, `*.name`, and a hosts line to a null address. A comment and a
      blank line are skipped, and an unsupported rule or an unusable name refuses the file
      naming the line. The entry bound refuses with both numbers before anything is written.
- [x] A fuzz target for `read_line`, with seeds from the real formats. It holds the reader
      to answering every line, and to a name that reads back as itself and keys the way it is
      stored. 4.8 million runs found no crash, and the target is in both CI fuzz matrices.
- [x] A test that reads the four real files this feature is built against: Hagezi's
      `wildcard/pro-onlydomains.txt` and `wildcard/pro.txt`, and OISD small's `domainswild2`
      and `domainswild`. It is `crates/blocklist/tests/real_lists.rs`, and it holds the reader
      to four things: every line of a published body is a rule and every one of those names is
      blocked afterwards, the two spellings of one publisher compile to the same `Rules`, the
      promise in OISD's own header holds in the words the header uses, and the hardest real
      names are rules. The last one takes the punycode names, the longest name and the name of
      the most labels out of the file rather than naming them here. A lookup builds its key
      from the labels rather than from a `Name`, so the compile side and the query side do not
      share one encoder.
      The bodies in the repository keep each publisher's header and sample the body, because
      the four whole files are 11 megabytes and this repository is under 3. A copy of a whole
      file here is one day of one list, so what watches the publishers is a nightly workflow
      that fetches the four files and runs the same test over them whole: nothing invalid, the
      count each publisher declares, and the two spellings equal. It read 224,572 and 56,071
      rules with nothing invalid. Two mutations of the reader were run against the sampled
      tests and both failed them. `crates/blocklist/tests/lists/README.md` says where each file
      came from and how to refresh it, and `blocklist-sources` reads one of them off disk
      through a whole pass.
      The declared count is read by the test rather than by this build. The header reader
      itself, with the expiry and the title, is a task in `02-atomic-list-compilation.md`, and
      these fixtures are the real headers it will meet.
- [x] `manual/blocking.md`: what a source is, the two formats read today, how to allow a
      name, and what the counts mean. It also says what a blocked answer is and how to read
      the blocked rows out of the query log. It is in the table in `manual/README.md` and in
      the table in the repository `README.md`. The modes, the disable switch and the bypass
      list are tasks in `04-blocking-responses.md`, and the refusals a gate writes are in
      `02-atomic-list-compilation.md`.

## Testing

- **A hosts line and a domains line reach the same name.** `0.0.0.0 ads.example.com` and
  `ads.example.com` compile to one entry, and `duplicates` counts the second.
- **A hosts line to a real address is ignored**, and counted as ignored rather than read.
- **The subtree test is a label boundary.** `ads.example.com` blocks `img.ads.example.com`
  and does not block `adsnot.example.com`. The second name is the one that matters. Its
  reversed form has the entry as a byte prefix, so a prefix test without the boundary rule
  blocks it. `notads.example.com` does not test this, because its reversal differs earlier.
- **A literal dot inside one label is not a boundary.** A rule for `a.b.example.com` does
  not match the name whose third label is the two bytes `a.b`.
- **The publishers' own example holds.** An entry for `example.com` blocks `example.com` and
  `subdomain.example.com`, and does not block `thiseexample.com`. That is the sentence in
  the header of OISD's `domainswild2`, and it is the promise an operator is relying on.
- **The two spellings of one list agree.** Hagezi's `wildcard/pro.txt` and
  `wildcard/pro-onlydomains.txt` hold the same rules in the `*.name` and plain forms, so the
  two fixtures compile to the same set.
- **An ancestor deeper in the set does not hide a shallower rule.** With `ads.example.com`
  and `aaa.ads.example.com` both blocked, `zzz.ads.example.com` is blocked. This is the
  case one binary search gets wrong.
- **An exact entry blocks itself only.** With `subtree = false`, `img.ads.example.com` is
  not blocked by `ads.example.com`.
- **Allow beats block across sources.** A name blocked by one source and allowed by the
  operator is answered. A name allowed by one source is still blocked by another, where
  that source's exceptions are scoped to it.
- **A name nobody listed is not blocked**, over a set of two million generated names. A
  binary search that is off by one fails this and passes the others.
- **Every count is reported.** A body holding a comment, a blank line, a duplicate, a name
  outside ASCII, an ABP line and a good name produces one of each count.
- **A line that is not UTF-8 is invalid** rather than read as a name with a question mark
  in it.
- **A name too long, a label too long, and a name with a space** are each invalid.
- **A line of a megabyte is invalid** without being read as a name.
- **A source id that is a path is refused** before anything is written.
- **A `path` source that is a symbolic link is refused**, and so is one that leaves the
  config root.
- **A gzip body that expands past the limit is refused while it is read**, and the memory
  the process holds stays bounded while that happens.
- **An `http` URL is refused** with a message that says why.
- **An import of a file with one bad line writes nothing**, and the message names the line.
- **An export reads back in.** Export, import into an empty configuration, and compare.
- **A blocked query never reaches an upstream.** Point the server at an upstream that fails
  the test on any question at all, and assert the answer comes back without it.
- **The cache does not learn a blocking decision.** Ask as a blocked group, then as an
  allowed group, and assert the second answer is the real one.
- **A dynamic update is not answered with a block.** Send an UPDATE for a blocked name and
  assert the protocol error rather than the blocking response.
- **A two-question message is a format error**, not a blocked answer.
- **A `dig` against a running server**, which is what the exit criterion asks for:

```bash
# Blocked, so the answer is the block response rather than an address.
dig @127.0.0.1 ads.example.com A +short

# The name under it, which the subtree rule covers.
dig @127.0.0.1 img.ads.example.com A +short

# The name a prefix test would block wrongly.
dig @127.0.0.1 adsnot.example.com A +short

# Allowed by a manual entry, so a real answer comes back.
dig @127.0.0.1 clicks.example.com A +short
```

## References

- `02-atomic-list-compilation.md` - the pass, the gates, the artifact, and a fetch that
  fails.
- `03-abp-syntax.md` - the Adblock Plus subset, which this reader counts as unsupported
  until that feature lands.
- `04-blocking-responses.md` - what the server answers for a blocked name.
- `06-client-groups.md` - which sources a group names, and the check that a group names a
  source that exists.
- `08-cname-cloaking.md` - the second test, against the names in an answer.
- `03-config-store-and-api/02-config-files.md` - the path checks and the size bounds this
  feature closes.
- `03-config-store-and-api/07-hot-reload.md` - the published snapshot the manual entries
  travel in.
- `03-config-store-and-api/09-http-api.md` - `/api/blocking`, the resource this
  configuration belongs to.
- `03-config-store-and-api/11-query-log.md` - the `block_list`, `block_rule` and
  `block_name` columns, which exist and are empty until this feature.
- `00-project/02-decisions.md` - ADR-001 (the stacks), ADR-004 (the cache stays
  policy-neutral), ADR-005 (every change through the write path), ADR-015 (per-client
  policy is core).
- [Hagezi](https://github.com/hagezi/dns-blocklists) - the lists this reads, and the table
  in that README saying which form each server consumes.
- [OISD](https://oisd.nl/) - the other publisher, whose `domainswild` and `domainswild2`
  files are the same two forms.
