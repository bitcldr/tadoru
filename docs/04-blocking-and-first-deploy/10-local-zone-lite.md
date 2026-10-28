# Local Zone, Lite

Tracked in [#41](https://github.com/bitcldr/tadoru/issues/41).

## What

Names this server answers for itself. `nas.home.arpa` resolves to the machine in the
cupboard, and `printer.home.arpa` to the printer. A query for a name the zone does not
hold gets NXDOMAIN from this server rather than from the internet.

The zone is data in an RFC 1035 master file, not a rewrite rule. It holds A, AAAA, CNAME, PTR and
TXT records, with a SOA at the apex. The lookup keeps the semantics a resolver expects: the
authoritative answer bit, NODATA against NXDOMAIN, and a CNAME followed the way a recursive server
follows one.

Nothing here does zone transfers, dynamic updates or DNSSEC. Phase 09 is the zone engine, and
this is the part of it a first deploy cannot do without. Wildcard owners are the one piece of
phase 09 feature 1 that landed early. This engine holds no delegation at all, and RFC 4592 has
one rule about delegation (ADR-056). That rule never applies here.

## Why

A homelab has names. Typing an address into every device is what people do before they run
a DNS server. It is the first thing they stop doing after.

The reason this is data rather than a rewrite table is phase 09. A rewrite table answers
the same questions today and grows into a different thing: it has no SOA, so it cannot say
NODATA correctly, and it has no apex, so it cannot say what it is authoritative for. Phase
09 then replaces it rather than extends it, and every zone an operator wrote moves.

So the shape is a zone from the start. Small, and honest about what it is.

## Spec

Three documents carry the rules this keeps. [RFC
1034](https://datatracker.ietf.org/doc/html/rfc1034) section 4.3.2 has the lookup. [RFC
1035](https://datatracker.ietf.org/doc/html/rfc1035) sections 3.3 and 5 have the records
and the file format. [RFC 2308](https://datatracker.ietf.org/doc/html/rfc2308) says what a
negative answer carries.

### Where a zone lives

The two files phase 03 already reserved (`03-config-store-and-api/02-config-files.md`):

| File                           | Holds                                                |
| ------------------------------ | ---------------------------------------------------- |
| `zones/<zone-id>/zone.toml`    | The zone's name, and that it is a local primary zone |
| `zones/<zone-id>/records.zone` | The records, as an RFC 1035 master file              |

Both are configuration, so a zone edit is a revision with an audit row, a validation pass and a
rollback (ADR-005, ADR-013). A hand edit is picked up by the watcher like any other file
(`03-config-store-and-api/05-file-watcher.md`).

```toml
# zones/home-arpa/zone.toml
name = "home.arpa"
kind = "primary"
```

```
; zones/home-arpa/records.zone
$TTL 300
@       IN SOA  ns.home.arpa. admin.home.arpa. ( 1 3600 600 604800 300 )
@       IN NS   ns.home.arpa.
ns      IN A    192.168.1.2
nas     IN A    192.168.1.10
nas     IN AAAA 2001:db8::10
printer IN A    192.168.1.11
files   IN CNAME nas
```

### Which name to use

`home.arpa` is the name for this ([RFC 8375](https://datatracker.ietf.org/doc/html/rfc8375)).
It is reserved for the purpose, nobody delegates it, and nothing on the internet answers for it.

Two names to avoid, and the reason for each. `.local` belongs to multicast DNS ([RFC
6762](https://datatracker.ietf.org/doc/html/rfc6762)), so a unicast zone called `.local`
fights with every Apple device on the network. A made-up name such as `.lan` or `.home` is
one somebody can delegate for real. A house full of devices then trusts a stranger's zone.

Nothing here refuses a zone name. An operator with `example.com` delegated to them is entitled to
serve it locally, and the manual page says which names cost them what.

### The lookup, and the five answers it gives

A query whose name is inside a local zone is answered by this server and never forwarded. The
answers, in the order the lookup decides them:

| Case                                                    | Answer                                    |
| ------------------------------------------------------- | ----------------------------------------- |
| The question type is CNAME and the name holds one       | That CNAME, and no chase                  |
| The name holds records of the type asked for            | Those records, AA set                     |
| The name holds a CNAME and the question is another type | The CNAME, then the target chased         |
| The name has no records and some name below it does     | NOERROR, no records, the SOA in authority |
| The name holds no record of that type                   | NOERROR, no records, the SOA in authority |
| The name is not in the zone at all                      | NXDOMAIN, the SOA in authority            |

A question for the CNAME type is answered with the CNAME itself. Chasing it answers a
different question, and a client asking what the alias is wants the alias. Review found
the first draft chasing it.

The fourth row is the empty non-terminal, and review found it missing. If `a.b.home.arpa` exists,
then `b.home.arpa` exists as a name with no records of its own. A query for it is NODATA rather than
NXDOMAIN, and the difference matters: NXDOMAIN says nothing below this name exists either
([RFC 8020](https://datatracker.ietf.org/doc/html/rfc8020)), and something does.

NODATA and NXDOMAIN mean different things, and a rewrite table gets both wrong. The first says the
name is there and has nothing of that type. The second says the name is not there at all.

Both negative answers carry the zone's SOA in the authority section. The lifetime on it is the
smaller of the SOA record's own TTL and the SOA's minimum field
([RFC 2308](https://datatracker.ietf.org/doc/html/rfc2308) section 5). This server's resolver
already computes it that way for the answers it caches, and review found the first draft naming the
minimum alone.

That is what a zone is for. It is the opposite of the deliberate absence in
`04-blocking-responses.md`: a blocked answer is policy and must not be cached, and a zone answer is
data worth caching.

### The AA bit, and what it is a claim about

An answer out of a local zone sets the authoritative answer bit. This server holds the zone, so the
claim is true.

The bit stays set where a local CNAME's target is chased outside the zone. AA is a claim
about the question's name, or about the first owner in the answer. Both are inside the
zone ([RFC 1035](https://datatracker.ietf.org/doc/html/rfc1035) section 4.1.1). The
records from elsewhere sit behind an alias this server is authoritative for. That is the
ordinary shape of an authoritative answer with a chased alias in it. Review found the
first draft clearing the bit, which understates what this server knows about the name it
was asked.

The RA bit stays as it is elsewhere, because recursion is still offered for the names this server
does not hold.

### Chasing a CNAME

A CNAME whose target is inside a local zone is followed inside the zone, and the answer holds every
record of the chain.

A CNAME whose target is outside every local zone goes through the ordinary path: the cache, then the
resolver. That chase is a query this server makes on a client's behalf, so it carries everything an
ordinary query carries. Review found the first draft calling it "the ordinary path" and leaving the
list to somebody's imagination:

- The client's RD bit. A client that did not ask for recursion gets the CNAME and no chase.
- The recursion access list of `11-first-deploy-safety.md`. A client with no right to ask this
  server to resolve things gets the CNAME and no chase.
- The deadline of the original request, so a chase cannot outlive the query that caused it.
- The forwarders of `12-reverse-forwarding.md`, because a target inside a forwarded suffix goes to
  that forwarder.
- The rebinding check of `11-first-deploy-safety.md`, because a chased answer is an answer from
  outside.
- No bound of its own on the chain beyond this server. The eight links are a bound on the local
  chain, counted while the revision is checked. The chase is one query, and the forwarder returns
  whatever chain it followed in one message, so nothing here walks those links. The cache bounds
  the chain it assembles itself at sixteen hops, which is a different chain: the one it builds out
  of records it already holds.

A chain inside the zones is bounded at eight links, and a longer one is a refused revision rather
than a runtime error. A loop between two local names is the same refusal. Both are found while the
zone is validated, which is where a zone with a mistake in it belongs.

### What is not here, and where it is

| Not here                    | Where    |
| ---------------------------- | -------- |
| Zone transfers and NOTIFY    | Phase 12 |
| Dynamic updates              | Phase 09 |
| DNSSEC signing               | Phase 13 |
| MX, SRV, NAPTR and the rest  | Phase 09 |

Wildcards landed here, ahead of phase 09. ADR-056 found that this engine's own limits remove the
hard part of [RFC 4592](https://datatracker.ietf.org/doc/html/rfc4592). A wildcard does not match
a name that exists. `Zone::wildcard_look_up` runs the closest-encloser algorithm for that rule. A
wildcard does not match across a delegation, but no code here needs that rule. An NS record below
the apex is always a refused revision. So no delegation ever exists to cross. A wildcard also
interacts with NODATA. A wildcard owner with no record of the asked type answers NODATA, not
NXDOMAIN. The name exists. The type does not.

An owner name starting with `*` compiles into a label spelled `*`, the same as any other label.
RFC 1034 section 4.3.3 gives that label its meaning at lookup time, not at parse time. Two things
still refuse a revision. A `*` label outside the wildcard rules stays a plain label, never a
pattern. An NS or SOA record at a wildcard owner is refused too, by the apex-only rules already
in place for both.

The record types are the ones a homelab writes by hand. A file holding a type this build does not
know is a refused revision naming the type and the line. So nobody discovers the gap from a missing
answer.

An NS record is accepted at the apex and refused anywhere else. An NS below the apex is a
delegation, and answering one means a referral with glue, which is phase 09's work. Review
found the first draft parsing NS records into a type that cannot express a delegation.
Such a build answers a delegation as ordinary data. Phase 09 lifts this refusal: an NS set below
the apex is a cut (`09-authoritative-zones/01-zone-lookup.md`).

### What names a zone

The directory name under `zones/` is the zone's identity, and the zone's own name is a field inside
it. So `zones/home-arpa/` holds a zone called `home.arpa`, and the two are not the same string.

That split is what ADR-022 asks for. An identity has to stay the same while the content changes. A zone
renamed from `home.arpa` to `house.arpa` keeps its directory, its history and its rollbacks. A
directory renamed is a different zone: the old one is deleted and a new one added, in one revision
where an operator does both.

Two zones with one name in two directories are a refused revision. Two directories are two
identities, and one name answered by two zones is a question with two answers.

### The limits

| Limit                     | Default | Because                                                                  |
| ------------------------- | ------- | ------------------------------------------------------------------------ |
| Zones                     | 50      | A homelab has one or two. Fifty is room, not a plan                      |
| Records per zone          | 10,000  | A zone this size is a generated zone, and phase 09 is where those belong |
| Names per zone            | 50,000  | Owners plus the empty names above them, which records alone do not bound |
| Chain length inside zones | 8       | A chain longer than this is a mistake, and it is found while validating  |
| One TXT record            | 65,535 bytes | RDLENGTH is 16 bits, so a longer record cannot go on the wire        |
| Words on one line         | 65,543  | The payload limit plus four words, which bounds what one line allocates  |

Each is checked while the generation is checked, so a zone past a limit never becomes current.

The name limit is separate from the record limit because one does not bound the other. A name of
127 labels names 126 names above it, so ten thousand deep records name a million names. The reader
counts names while it builds the map, and it refuses past the limit. It counts records at the line
that passes the limit, rather than after the whole file is in memory. Review found both gaps.

The chain limit counts links across the whole set of zones, not inside one zone. Two zones whose
aliases point into each other each pass on their own, and the chain between them never ends.

### Where the zone sits in a request

After the blocking test and before the cache, which is the order the architecture already sets
(`00-project/01-architecture.md`). Three consequences:

- A name in a local zone that a blocklist also blocks is blocked. The policy is about what a
  client is allowed to reach, and the zone is about what an address is.
- A local answer is not cached, because there is nothing to cache: the zone is in memory and the
  lookup is a map read.
- A local zone hides an external name of the same name. A zone for `example.com` means this
  server answers for it and never asks the internet, which is what a split horizon is and what an
  operator who writes it means.

## Design

Crate `zone` in the crate map is phase 09's engine, and this feature is the first thing in it. It
consumes compiled zone data and never opens a file, which is the rule the map already sets
(`00-project/01-architecture.md`).

```rust
/// One zone, compiled from its master file, ready to answer.
pub struct Zone {
    pub id: ZoneId,
    pub apex: Name,
    pub soa: Soa,
    /// Every name that holds records, with its record sets.
    names: HashMap<Name, Records>,
    /// Every name that exists because something below it does.
    ///
    /// An empty non-terminal answers NODATA rather than NXDOMAIN, and a map of names with
    /// records cannot tell the two apart. Built once, from the names above every record's
    /// owner. Found by review.
    empty: HashSet<Name>,
}

/// What the lookup found.
pub enum Found<'a> {
    /// Records of the type asked for.
    Data(&'a [Record]),
    /// A CNAME to follow, and its record.
    Alias(&'a Record),
    /// The name is here, with records of another type or none at all.
    NoData,
    /// The name is not in this zone.
    Missing,
}

impl Zone {
    pub fn look_up(&self, name: &Name, qtype: RecordType) -> Found<'_>;
}

/// The zones of one revision, matched longest suffix first.
pub struct Zones(Vec<Zone>);

impl Zones {
    /// The zone that holds this name, or `None`.
    pub fn covering(&self, name: &Name) -> Option<&Zone>;
}
```

`Found` is four answers rather than an `Option`, because NODATA and NXDOMAIN are different answers
and an `Option` has one way to say no. That distinction is the reason this is a zone rather than a
table.

`covering` matches the longest apex that is a suffix of the name. So a zone for
`home.arpa` and one for `iot.home.arpa` both work, and the more specific one wins.

The parser for the master file lives in `zone` as well, and it is a fuzz target. Its input is a
file an operator writes, so it never panics and every refusal names a line.

### What ANY answers, decided while building

A question of type ANY is answered with every record the name holds, the CNAME among them. The
table above has no row for ANY, and both answers are defensible.
[RFC 8482](https://datatracker.ietf.org/doc/html/rfc8482) covers an authoritative server as well as
a resolver, and it permits a smaller answer rather than requiring one. So this is a choice, not a
rule the server breaks. Review corrected an earlier claim here that the document was about open
resolvers alone. Two reasons to send the whole set. NODATA for a name that plainly holds records
reads as a defect to whoever runs `dig ANY`. The amplification a small answer prevents needs a
server that answers the internet, and this one answers a LAN. A name holds one CNAME and nothing
else, so ANY at an alias is that CNAME and no chase.

### What the reader refuses, and what it refuses on purpose

A zone that reads is a zone the query path cannot answer wrongly from, so the reader refuses more
than a syntax error. Review added four of these rules.

- An apex with no NS record ([RFC 1034](https://datatracker.ietf.org/doc/html/rfc1034) section
  4.2.1). Without it the server answers NODATA to the question every resolver asks of an
  authoritative server.
- Two CNAME records at one name ([RFC 2181](https://datatracker.ietf.org/doc/html/rfc2181) section
  10.1). One name is one alias, and an A question through the pair followed whichever came first.
- Records of one name and one type with different lifetimes (RFC 2181 section 5.2). They go in one
  answer, and one answer carries one lifetime.
- A chain of aliases that leaves the zone and comes back. The budget counts links across the set.

Two refusals are narrower than the format allows, and both stay that way.

A quoted owner name is refused. RFC 1035 section 5.1 expresses the labels of a domain name as
character strings. A character string can carry quotes, so the form itself is arguable. The meaning
is not. Under one reading the dots inside the quotes separate labels, and under the other they belong
to the label. A second review pass argued that the quotes make the dot label content. That is one of
the two readings rather than the only one. Taking it silently gives the operator a name they did not
write. A refusal names the line, and the operator writes `odd\.name` instead, which means one thing.

A quoted string is refused where it does not end on the line it started. Reading it across lines
turns one missing quote into a file that means something else, and the file still reads. The refusal
names the line the quote opened on. An escape does not carry the line end either, inside a quoted
string or outside one. Review found both arms storing that line end and reading on, so one character
stepped around the rule. The word then held a byte no name holds, and the line count stayed behind
the reader.

Two more rules came out of the same review. `CLASS1` is IN written the numbered way
([RFC 3597](https://datatracker.ietf.org/doc/html/rfc3597) section 5), so it reads as IN rather than
joining the classes this server refuses. A record without its own lifetime takes `$TTL`. Without
`$TTL`, it takes the last lifetime a record stated, which
[RFC 2308](https://datatracker.ietf.org/doc/html/rfc2308) section 4 allows. A third word after
`$TTL` or `$ORIGIN` is refused, because reading the value and dropping the rest hides a mistake.

The second pass added two refusals about the shape of a line. One line holds at most 65,543 words,
which is the payload limit plus the owner, the lifetime, the class and the type. Only a TXT record
takes many words, and each of its strings carries a length byte, so no valid record passes that
number. Without the limit a line of two million words allocated every one of them, to be refused for
having four too many. Two words with nothing between them are refused as well, such as
`"left""right"`. An entry separates its items by a space or a tab (RFC 1035 section 5.1). Reading the
pair as two strings accepts a line that is missing one.

This second rule refuses a line other readers accept. Review reads BIND as taking `"left""right"` as
two strings, and its own attempt to run `named-checkzone` and measure that failed. The rule here is
not the ambiguity rule the paragraphs above use, because nothing about the pair is ambiguous. It is a
judgment about what somebody meant: a missing space is more likely than a deliberate joining. The
cost of being wrong is a refusal that names the line, and the operator adds the space.

A zone is validated on its own, and the set is validated after that. So the parent zone's records
below a child zone's apex are validated too. The child answers for those names, so the parent's
record there is unreachable. Review called the refusal of such a pair wrong, because the child
shadows the record that closes the loop. It stays. The alternative makes one zone valid or invalid
according to which other zones exist. Then adding a zone breaks a zone nobody edited, and rolling one
back changes the verdict on another. The unreachable record is itself the mistake, and a refusal
that names its line is what the operator needs.

### Two additions to `dns-proto`, and why they are there

Reading a name written as text is `dns-proto`'s job, not this crate's. `Name::from_text` reads
presentation format ([RFC 1035](https://datatracker.ietf.org/doc/html/rfc1035) section 5.1), which is
what `Display` writes. One direction round-trips: a name written and read again is the same name.
The other normalizes instead. `a\q` and `aq` are one name, because `\X` is `X` for any `X` that is
not a digit, so writing that name gives `aq.`. Review found the doc comment claiming an exact
inverse in both directions. The escapes belong beside the code that writes them, and one test
covers each direction. `Name` keeps its bytes private, so nothing outside that crate
can build a name from text anyway. It returns `Option` rather than `ProtoError`. That error type is
about bytes off a socket, with an offset in each variant. The caller here knows the line number a
message needs. `Name::parent` is the second addition. A suffix of a name is a name, and the walk
up a name is what finds the empty non-terminals.

The file syntax stays in `zone`: `$TTL`, `$ORIGIN`, `@`, a relative name, a comment, a quoted string
and the parentheses that join lines.

`config` validates a zone while a generation is checked: it parses the file, builds the `Zone`, and
refuses the revision where anything is wrong. So a zone that reaches the snapshot already parsed,
and the query path has no error case beyond "no zone covers this name". The validation landed with
the config files. The snapshot field and the query path land with the wiring task below, so until
that task is ticked a zone is checked and answers nothing.

## Tasks

- [x] The `zone` crate, with its `description`, and the crate map row filled in
      `00-project/01-architecture.md`.
- [x] `Name::from_text` and `Name::parent` in `dns-proto`, with a round trip against `Display`.
      Reading a name written as text belongs beside writing one, and the walk up a name finds the
      empty non-terminals. Neither existed, and the file did not list them.
- [x] The master file parser: `$TTL`, `$ORIGIN`, relative and absolute names, SOA, NS at the apex,
      A, AAAA, CNAME, PTR and TXT. A type it does not know, and an NS below the apex, are each a
      refused revision naming the line.
- [x] Other data at a CNAME owner is a refused revision, which
      [RFC 1034](https://datatracker.ietf.org/doc/html/rfc1034) section 3.6.2 forbids.
- [x] The four consistency rules review added: an apex NS, one CNAME per name, one lifetime per set
      of records, and a chain of aliases counted across zones rather than inside one.
      "What the reader refuses" above has the reason for each.
- [x] The reader bounded while it reads: records counted at the line that passes the limit, a name
      count of its own, and a TXT record refused past 65,535 bytes. One line holds a bounded number
      of words too, so it cannot allocate more of them than any record takes.
- [x] `zone.toml` with `name` and `kind`, the pair of files validated together, and the directory
      name as the zone's identity.
- [x] Two zones with one name is a refused revision, and the refusal names both directories.
- [x] Every zone change of one watcher pass in one command, which the file did not list. A zone is
      two files, so a command per file makes half a zone, and a command per zone loses a renamed
      zone. The cost is that one broken zone refuses every zone change beside it, including one
      saved later. Somebody fixes that zone, or moves it out of `zones/`.
- [x] The restore path checking a staged zone with the write path's own walk, which the file did not
      list. It read the archive's manifest, so a crafted archive held a tree the server refuses. It
      also judged a path only after reading its bytes, so a stray file that is not text was skipped.
- [x] The zones directory spelled another way refused on every path, which the file did not list.
      One case-insensitive filesystem holds `Zones/` and `zones/` as one directory, so the write
      path wrote an ordinary file into a zone.
- [x] `Zone::look_up` with the five answers, the empty non-terminal set, and a CNAME question
      answered without a chase.
- [x] `Zones::covering` with the longest suffix.
- [x] Negative answers carrying the SOA, with the lifetime as the smaller of its TTL and its
      minimum. (`Zone::negative_soa` gives the record. The pipeline puts it in the authority section.)
- [x] The AA bit set for a local answer, including one whose alias was chased outside the zone.
- [x] The external chase carrying the RD bit, the deadline, and the forwarder of the revision. The
      chain comes back whole, so there is no hop to count outside. The local hops are bounded where
      the revision is checked.
- [x] A transfer of a local zone refused, which the file did not list. `AXFR` reached the lookup,
      found no record of that type, and answered NOERROR with the SOA. That reads as an empty zone.
      The refusal ended up in the policy step, beside the other protocol refusals, because review
      walked it up through three wrong places. Above the lookup a name outside every zone went to
      the forwarder. Above the zones but below the blocking test, the canary name and a blocked
      name answered a transfer request with an address. The built-in answers sit inside the blocking
      test, so they ran first. Nothing about the name decides a transfer. The decision belongs where
      the pipeline reads no name yet.
- [x] The response code for a transfer, which the first draft cited wrongly. It named RFC 5936
      section 6.1 for REFUSED, and that section does not exist. RFC 5936 section 2.2 recommends
      NotAuth(9) for a zone the server does not hold. This build answers REFUSED for every name,
      which is RFC 1035 section 4.1.1: the server declines the operation as policy. Two reasons.
      This build holds no transfer of any zone, so "ask the server that has it" is not why it says
      no. And two codes tell an unauthenticated client which zones exist, which one code does not.
      `12-zone-replication/` builds transfers, and that is where the second code earns its place.
- [x] The transfer branch inside `Answer::blocked` deleted, with the AXFR column of the mode table
      in `04-blocking-responses.md` and in `manual/blocking.md`. Once the policy step refuses a
      transfer, that branch was unreachable, and the column read as a mode decision. Its unit test
      asserted the row named the rule that refused the transfer, which no rule did. Found by review.
- [x] The chase reading the recursion access list and the rebinding check (both from
      `11-first-deploy-safety.md`) and the forwarded suffixes (from `12-reverse-forwarding.md`).
      All three apply to the chase, because the chase is an ordinary query. A client outside the
      list gets the aliases and no chase. The answer goes through `rebound`, and the destination is
      the one the target's own suffix names.
- [x] The three limits, checked while validating, each naming its number.
- [x] A fuzz target for the master file parser, with seeds from real zone files.
- [x] `manual/zones.md`: the two files, `home.arpa`, the names to avoid, and what this build does
      not do yet. A new page goes in both README tables.
- [x] The pages the deleted stub made stale, which the file did not list: `manual/install.md`
      and the repository `README.md` told the reader to ask for `example.test`, and
      `manual/troubleshooting.md` named it as the test of a listener.
- [x] Tests holding `manual/zones.md` to the lists the code owns, which the file did not list. They
      cover the record types, the two directives and their count, and the class words. They also
      cover the two lengths, the four limits, the four names of the layout, and the names an editor
      leaves behind. The page publishes each list in prose, and prose goes stale the day the code
      changes. TXT joined `HELD`. The directives, the class words and the skipped name shapes became
      named lists, so the reader and the page read one list per subject. `CLASS1` is now read
      without case, the way `IN` already was, because one list is matched one way.
- [x] Three rounds of tightening the same tests. Each round came from a review that wrote out the
      page edit it still passes. Each test now reads one section of the page. A section with its
      table deleted no longer passes on the next section's table. Every scan drops the fenced
      examples, so a claim written in a shell comment is not a claim. The layout test reads the
      examples an operator copies. It reads every line that sets the kind, so one example cannot
      set one kind and name another in a comment. The tests refuse four page shapes instead
      of reading them wrong: a tilde fence, an HTML comment, an indented heading or fence, and a
      link reference definition. Markdown renders the last one as nothing, so a claim written that
      way is a claim no reader sees. These tests match text rather than parse Markdown, so refusing
      is the honest answer.
- [x] A test putting each skipped name shape through `skipped_name` (then `ignored_name`) on its own, which the review
      asked for after the list test landed. The lists hold what the page names, and this holds the
      code to the lists. The older test does not: each of its names starts with a dot or ends with a
      tilde, so a build that read the first ending alone still passed it. `records.zone.tmp` is the
      name that tells the two rules apart.

## Testing

- **A name in the zone answers with AA set**, and the same name outside the zone is forwarded.
- **NODATA and NXDOMAIN are told apart.** A name with an A record answers NOERROR with no records
  for AAAA, and a name that is not in the zone answers NXDOMAIN. Both carry the SOA.
- **An empty non-terminal is NODATA.** With `a.b.home.arpa` in the zone, a query for `b.home.arpa`
  answers NOERROR with no records rather than NXDOMAIN.
- **The negative lifetime is the smaller of the two numbers.** A SOA with a TTL of 60 and a minimum
  of 300 gives 60, and the reverse gives 60 as well.
- **A CNAME question is answered with the CNAME**, and no target records are added.
- **Other data at a CNAME owner is a refused revision.**
- **A local CNAME is chased.** `files.home.arpa` answers the CNAME and the target's A record in one
  answer, with AA set.
- **A CNAME leaving the zone is resolved, and AA stays set.** The answer holds the local CNAME and
  the external records.
- **A client with RD clear gets the CNAME and no chase**, and so does a client outside the recursion
  list.
- **A chase inherits the deadline.** A slow target does not let a query outlive the deadline of the
  request that caused it.
- **A transfer is REFUSED wherever the name is**, for `AXFR` and for `IXFR`, with no SOA in the
  answer. Three names: inside a local zone, outside every zone, and the canary name the blocking
  test answers from a table. Nothing goes upstream. Its query log row says `local` and names no
  rule, even for a name the lists block, because no rule refused it.
- **A chain into a second local zone carries the second zone's SOA.** The two minimums differ, so
  the lifetime says which zone denied the name.
- **A CNAME loop is a refused revision**, and so is a chain of nine. A loop between two zones is
  refused as well, and so is a chain of five links in one zone and four in the other.
- **An NS below the apex is a refused revision**, and one at the apex is accepted.
- **An apex with no NS record is a refused revision.** An NS at another name does not satisfy it.
- **Two CNAME records at one name are a refused revision**, and so are two A records at one name with
  different lifetimes. Two types at one name keep their own lifetimes.
- **A name count of its own.** Eight thousand records of six labels each name more than fifty
  thousand names, which the record limit does not catch.
- **A TXT record past 65,535 bytes is refused** while the reader reads the strings.
- **A line of more words than any record takes is refused** as the line is cut into words.
- **`manual/zones.md` names every type, every directive, every class word, every length, every limit
  and every name of the layout.** Each test reads the page beside the list it belongs to. A change
  to one and not the other fails the build. A mutation of the page proved each test.
- **Two words with no space between them are refused.** A parenthesis and a comment still need none.
- **A word does not carry the line end after an escape**, quoted or not. Both arms refuse it, and an
  escape of any other byte still reads.
- **The apex records read in any order.** An NS written above the SOA satisfies the apex NS rule.
- **A name a line wrote is counted once.** A zone of about 48,000 names is accepted, and the same
  file with the name limit counted twice was refused.
- **A chain that many aliases share is counted from each of them.** Eight links across two zones is
  accepted and nine is refused, whichever zone the walk reaches first.
- **A word after what a directive takes is refused**, for `$TTL` and for `$ORIGIN`.
- **`CLASS1` reads as IN**, and a record with no lifetime takes the last one stated.
- **Two zones with one name are refused**, and a renamed zone in one directory keeps its history.
- **The longest apex wins.** With zones for `home.arpa` and `iot.home.arpa`, a name under the second
  is answered by the second.
- **A blocklist beats the zone.** A name in a local zone that a source blocks is blocked, and the
  log row says so.
- **A relative name and an absolute name mean the same record**, which is what `$ORIGIN` handling is
  for.
- **An unknown record type is a refused revision** naming the type and the line number.
- **Each limit refuses** with its number in the message.
- **A zone survives a rollback.** Edit a zone, roll back, and assert the old records answer again.
- **`dig` against a running server:**

```bash
dig @127.0.0.1 nas.home.arpa A +short        # 192.168.1.10
dig @127.0.0.1 nas.home.arpa MX +noall +authority   # NOERROR, SOA in authority
dig @127.0.0.1 nothing.home.arpa A            # NXDOMAIN, SOA in authority
dig @127.0.0.1 files.home.arpa A +noall +answer     # CNAME then A, AA set
dig @127.0.0.1 files.home.arpa CNAME +short   # the alias, not the address
```

## References

- `11-first-deploy-safety.md` - the private reverse zones, which are local zones of a kind.
- `12-reverse-forwarding.md` - what happens to a reverse name this server does not hold.
- `01-blocklist-engine.md` - the test that runs before the zone lookup.
- `04-blocking-responses.md` - the other synthesized answer, and why it carries no SOA.
- `03-config-store-and-api/02-config-files.md` - the two zone files, reserved there.
- `03-config-store-and-api/05-file-watcher.md` - how a hand edit to a zone becomes a revision.
- `00-project/01-architecture.md` - the `zone` crate's rule: compiled data in, no storage.
- [RFC 1034](https://datatracker.ietf.org/doc/html/rfc1034) section 4.3.2 - the lookup.
- [RFC 1035](https://datatracker.ietf.org/doc/html/rfc1035) sections 3.3 and 5 - the records and
  the file format.
- [RFC 2308](https://datatracker.ietf.org/doc/html/rfc2308) - negative answers and the SOA.
- [RFC 8375](https://datatracker.ietf.org/doc/html/rfc8375) - `home.arpa`.
- [RFC 4592](https://datatracker.ietf.org/doc/html/rfc4592) section 2.2 - closest-encloser
  wildcard matching, less the delegation rule this engine has no use for.
