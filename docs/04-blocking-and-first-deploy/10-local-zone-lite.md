# Local Zone, Lite

## What

Names this server answers for itself. `nas.home.arpa` resolves to the machine in the
cupboard, and `printer.home.arpa` to the printer. A query for a name the zone does not
hold gets NXDOMAIN from this server rather than from the internet.

The zone is data in an RFC 1035 master file, not a rewrite rule. It holds A, AAAA, CNAME, PTR and
TXT records, with a SOA at the apex. The lookup keeps the semantics a resolver expects: the
authoritative answer bit, NODATA against NXDOMAIN, and a CNAME followed the way a recursive server
follows one.

Nothing here does zone transfers, dynamic updates, wildcards or DNSSEC. Phase 09 is the zone
engine, and this is the part of it a first deploy cannot do without.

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

| File                            | Holds                                                  |
| ------------------------------- | ------------------------------------------------------ |
| `zones/<zone-id>/zone.toml`     | The zone's name, and that it is a local primary zone    |
| `zones/<zone-id>/records.zone`  | The records, as an RFC 1035 master file                 |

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

`home.arpa` is the name for this ([RFC
8375](https://datatracker.ietf.org/doc/html/rfc8375)). It is reserved for the purpose,
nobody delegates it, and nothing on the internet answers for it.

Two names to avoid, and the reason for each. `.local` belongs to multicast DNS ([RFC
6762](https://datatracker.ietf.org/doc/html/rfc6762)), so a unicast zone called `.local`
fights with every Apple device on the network. A made-up name such as `.lan` or `.home` is
one somebody can delegate for real. A house full of devices then trusts a stranger's zone.

Nothing here refuses a zone name. An operator with `example.com` delegated to them is entitled to
serve it locally, and the manual page says which names cost them what.

### The lookup, and the five answers it gives

A query whose name is inside a local zone is answered by this server and never forwarded. The
answers, in the order the lookup decides them:

| Case                                                | Answer                                    |
| --------------------------------------------------- | ----------------------------------------- |
| The question type is CNAME and the name holds one    | That CNAME, and no chase                  |
| The name holds records of the type asked for          | Those records, AA set                     |
| The name holds a CNAME and the question is another type | The CNAME, then the target chased      |
| The name has no records and some name below it does   | NOERROR, no records, the SOA in authority |
| The name holds no record of that type                 | NOERROR, no records, the SOA in authority |
| The name is not in the zone at all                    | NXDOMAIN, the SOA in authority            |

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
- The rebinding check, because a chased answer is an answer from outside.
- A budget of eight hops for the chase itself, counted with the local hops.

A chain inside the zones is bounded at eight links, and a longer one is a refused revision rather
than a runtime error. A loop between two local names is the same refusal. Both are found while the
zone is validated, which is where a zone with a mistake in it belongs.

### What is not here, and where it is

| Not here                        | Where                          |
| ------------------------------- | ------------------------------ |
| Wildcards, such as `*.home.arpa` | Phase 09                       |
| Zone transfers and NOTIFY        | Phase 10                       |
| Dynamic updates                  | Phase 09                       |
| DNSSEC signing                   | Phase 11                       |
| MX, SRV, NAPTR and the rest      | Phase 09                       |

Wildcards are left out on purpose rather than for time. The rules
([RFC 4592](https://datatracker.ietf.org/doc/html/rfc4592)) are subtle: a wildcard does not match
a name that exists, it does not match across a delegation, and it interacts with NODATA. Half a
wildcard is worse than none, because an operator writes one and believes it.

The record types are the ones a homelab writes by hand. A file holding a type this build does not
know is a refused revision naming the type and the line. So nobody discovers the gap from a missing
answer.

An NS record is accepted at the apex and refused anywhere else. An NS below the apex is a
delegation, and answering one means a referral with glue, which is phase 09's work. Review
found the first draft parsing NS records into a type that cannot express a delegation.
Such a build answers a delegation as ordinary data.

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

| Limit                    | Default | Because                                             |
| ------------------------ | ------- | --------------------------------------------------- |
| Zones                    | 50      | A homelab has one or two. Fifty is room, not a plan  |
| Records per zone         | 10,000  | A zone this size is a generated zone, and phase 09 is where those belong |
| Chain length inside zones | 8      | A chain longer than this is a mistake, and it is found while validating |

Each is checked while the generation is checked, so a zone past a limit never becomes current.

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

`config` validates a zone while a generation is checked: it parses the file, builds the `Zone`, and
refuses the revision where anything is wrong. So the running server holds zones that already
parsed, and the query path has no error case beyond "no zone covers this name".

## Tasks

- [ ] The `zone` crate, with its `description`, and the crate map row filled in
      `00-project/01-architecture.md`.
- [ ] The master file parser: `$TTL`, `$ORIGIN`, relative and absolute names, SOA, NS at the apex,
      A, AAAA, CNAME, PTR and TXT. A type it does not know, and an NS below the apex, are each a
      refused revision naming the line.
- [ ] Other data at a CNAME owner is a refused revision, which
      [RFC 1034](https://datatracker.ietf.org/doc/html/rfc1034) section 3.6.2 forbids.
- [ ] `zone.toml` with `name` and `kind`, the pair of files validated together, and the directory
      name as the zone's identity.
- [ ] Two zones with one name is a refused revision.
- [ ] `Zone::look_up` with the five answers, the empty non-terminal set, and a CNAME question
      answered without a chase.
- [ ] `Zones::covering` with the longest suffix.
- [ ] Negative answers carrying the SOA, with the lifetime as the smaller of its TTL and its
      minimum.
- [ ] The AA bit set for a local answer, including one whose alias was chased outside the zone.
- [ ] The external chase carrying the RD bit, the recursion list, the deadline, the forwarders, the
      rebinding check and a hop budget.
- [ ] The three limits, checked while validating, each naming its number.
- [ ] A fuzz target for the master file parser, with seeds from real zone files.
- [ ] `manual/zones.md`: the two files, `home.arpa`, the names to avoid, and what this build does
      not do yet. A new page goes in both README tables.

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
- **A CNAME loop is a refused revision**, and so is a chain of nine.
- **An NS below the apex is a refused revision**, and one at the apex is accepted.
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
- [RFC 4592](https://datatracker.ietf.org/doc/html/rfc4592) - the wildcard rules this defers.
