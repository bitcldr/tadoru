# Dynamic Updates

Tracked in [#188](https://github.com/bitcldr/tadoru/issues/188).

## What

A client changes the records of a zone with a DNS message: the UPDATE operation of
[RFC 2136](https://datatracker.ietf.org/doc/html/rfc2136). A DHCP server registers the name of a
laptop that it gave an address to. `nsupdate` adds a record from a script. The server checks
the update against a policy of the zone and applies it whole or not at all. It writes the change to
a journal before it answers.

The same path takes the record changes of the API and the challenge records of ACME
(`09-acme-dns01.md`). Every change to the records of a running zone is one transaction of its
journal (ADR-070). Records that an update added can age: the server removes the ones that nobody
refreshed for a time that the operator sets.

## Why

The fourth exit criterion of the phase is dynamic updates with security policies. Without them, a
name for each device on the network means a hand edit for each device. With them, the DHCP server
of the network, or the one of phase 15, keeps the names current, and the zone follows the network.

The journal is what makes an update safe to accept. An update that the server answered with NOERROR
must survive a crash a moment later. A rewrite of the whole master file per update is slow and
risks the file. An append of a few hundred bytes with a checksum is fast, and a torn append is found
and dropped.

## Spec

### The message (RFC 2136 section 2)

An UPDATE message uses opcode 5, and its four sections have new names:

| Wire section | UPDATE name   | Holds                                                    |
| ------------ | ------------- | -------------------------------------------------------- |
| Question     | Zone          | One entry: the apex of the zone, type SOA, class IN      |
| Answer       | Prerequisite  | Conditions that must hold before the change              |
| Authority    | Update        | The records to add and to delete                         |
| Additional   | Additional    | Nothing this phase reads. TSIG arrives in phase 12       |

A zone section with a count other than one, or with a type other than SOA, is FORMERR (section 3.1).
A zone that this server does not hold as a primary is NOTAUTH (section 3.1.1). That code tells a
stranger which zones exist. The operator's zone that covers the name of the zone section decides who
gets it: a sender inside the `query_from` of that zone and inside `from` of one of its update rules.
Where no operator's zone covers the name, no sender is such a sender. Every other sender gets the
answer of a name outside every zone: REFUSED, with no Extended DNS Error over UDP. The same holds for
a zone without a policy, for a sender outside every rule, and for a frozen zone. The transfer refusal
of phase 04 keeps one code for the same reason. This is a deviation from RFC 2136 section 3.1.1:
REFUSED in place of NOTAUTH, for every sender that the covering zone does not answer.

Records in the prerequisite and the update sections use the class to carry meaning, and the class
decides whether the record has data:

- Class IN has data, in both sections.
- Class ANY has none, and its RDLENGTH is zero, in both sections.
- Class NONE has none in the prerequisite section. In the update section it has data, because it
  names the one record to delete (section 2.5.4).

The reader of phase 01 refuses an A record with no data. So `dns-proto` reads these two sections with
a reader of their own, which applies the rule of the section and the class.

### Prerequisites (RFC 2136 section 2.4 and 3.2)

Every name must be in the zone, or the answer is NOTZONE. The TTL must be zero, or the answer is
FORMERR.

| Class | Type     | Data | Condition                          | Fails with |
| ----- | -------- | ---- | ---------------------------------- | ---------- |
| ANY   | ANY      | none | The name is in use                 | NXDOMAIN   |
| ANY   | a type   | none | A set of that type exists          | NXRRSET    |
| NONE  | ANY      | none | The name is not in use             | YXDOMAIN   |
| NONE  | a type   | none | No set of that type exists         | YXRRSET    |
| IN    | a type   | data | The set equals these records       | NXRRSET    |

A name is in use where it owns at least one record (section 2.4.4). An empty non-terminal owns none,
so it is not in use, although a query for it answers NODATA rather than NXDOMAIN (section 2.4.5). The
prerequisites read the records that the zone owns, never the answer of the lookup.

The last row compares whole sets. The records of one name and type in the prerequisite section are
one set. The zone must hold exactly those records, in any order and with any lifetime.

### The update section (RFC 2136 section 2.5 and 3.4)

A first pass checks every record before any change (section 3.4.1). A name outside the zone is
NOTZONE. A meta type in an add, or a deletion with a lifetime or data where none belongs, is FORMERR.

The second pass applies the records in order (section 3.4.2):

| Class | Type     | Data | Change                                                     |
| ----- | -------- | ---- | ---------------------------------------------------------- |
| IN    | a type   | data | Add the record                                             |
| ANY   | ANY      | none | Delete every set at the name                              |
| ANY   | a type   | none | Delete the set of that type at the name                   |
| NONE  | a type   | data | Delete the one record                                      |

The RFC sets these rules for the second pass:

- An add of a record that the zone already holds replaces it, which changes its lifetime.
- An add of a CNAME at a name with other data is ignored, and so is an add of other data at a CNAME
  owner (section 3.4.2.2). An add of a CNAME at a CNAME owner replaces the CNAME, because a name holds
  one alias.
- [RFC 6672](https://datatracker.ietf.org/doc/html/rfc6672) section 5.2 adds three rules for DNAME. An
  add of a DNAME at a CNAME owner is ignored. An add of a CNAME at a DNAME owner is ignored. An add of
  a DNAME at a name that holds one replaces it, because a name holds one DNAME. These run before the
  zone rules of this server.
- Section 5.2 also says that a DNAME added above existing names occludes them. They come back at
  the removal of the DNAME. This server refuses such an add with REFUSED instead. A zone of this
  server holds no data below a DNAME owner (`01-zone-lookup.md`). A checkpoint cannot write the
  occluded records into a file that the reader accepts. The deviation is recorded here, in this file, as AGENTS.md asks of the file that owns a `partial`
  row of RFC 6672. An operator deletes the names below first, then adds the DNAME.
- An add of a SOA with a larger serial, by RFC 1982 arithmetic, replaces the SOA. An add with another
  serial is ignored.
- The SOA is never deleted. The NS set of the apex is never deleted whole, and its last record stays
  (sections 3.4.2.3 and 3.4.2.4). In a zone with expiry times, its last record with no expiry time
  stays too (ADR-334 point 5, `11-console-parity/01-zone-editing.md`). A deletion of all sets at
  the apex leaves the SOA and the NS set.
- The whole update is one transaction. If any prerequisite fails, or any record of the first pass,
  nothing changes (section 3.7).
- A change that alters the zone moves the serial of the SOA forward (section 3.6), unless the update
  itself set a larger serial. An update that changes nothing leaves the serial alone.

The response repeats the header and the zone section, with the code and nothing else (section 3.8).

### What this server adds

- **One lifetime per set.** An added record whose set holds another lifetime gives the whole set its
  lifetime. RFC 2181 section 5.2 forbids two lifetimes in a set, and BIND does the same.
- **ANAME stays out of reach.** ANAME has no type number, so no update can name it (`03-aname.md`).
  An ANAME counts as a record of its owner for the prerequisites, so the owner is in use. A deletion
  of every set at an ANAME owner leaves the ANAME, the way it leaves the SOA and the NS set at the
  apex. An add of A or AAAA at an ANAME owner breaks a rule of the zone and is REFUSED.
- **The rules of the zone.** The result of an update must be a zone that the reader accepts: no data
  below a cut, no CNAME beside data, the limits of `01-zone-lookup.md`. An update whose result breaks a
  rule is REFUSED whole, with an Extended DNS Error of code 0 whose text names the rule.
- **A bound.** An update holds at most 1,000 records in its prerequisite and update sections together.
  More is REFUSED.
- **The serial scheme of the zone.** The serial moves by the scheme of `08-zone-defaults.md`.

### The policy (ADR-071)

The policy type and its check live in `zone`, because `pipeline` and `config` both check it and
neither depends on the other. Its networks are `dns_proto::IpNet` (ADR-073).

What is built (`crates/zone/src/policy.rs`, and `policy_of` in `crates/config/src/zones.rs`):

- `UpdatePolicy` holds one `UpdateRule` or more, and a zone carries it as `Zone::policy`, which an
  update keeps. `config` reads it from `[[update.allow]]` when it reads the zone, and when it checks
  `zone.toml` alone.
- A rule names one network and one name at least. A network is an `IpNet`. An IPv4 address or
  range in IPv6 form is refused. That includes `::/96` and each range inside it, except `::/127`,
  `::` and `::1`. A link-local address or range and a range of every address are refused too. A
  name is a `NamePattern`: the name, or `*.` and a name for the names below it, at or below the
  apex. A `*` elsewhere in a name is refused.
- `types` is `*` alone or names of types that a record has: a question type, OPT and the metadata
  types of RFC 6895 section 3.1 are refused. `udp` is `false` unless set.
- `[update]` with no rule is refused, because it reads like a policy and allows nothing.
- `types` also refuses the types that a signer makes, which `Zone::update` refuses on every add.
- `Zone::allows` holds an update to the policy: the update, the sender and whether it came over
  UDP in, yes or no out. The rules whose `from` holds the sender, and which take UDP where the
  update came over it, are the rules of the update. A sender outside every rule is refused, for an
  update of no record too. Each record is covered by one of these rules, and two records can be
  covered by two rules. A deletion of every set reads the types at the name from the zone that
  `allows` is asked of. The pipeline asks the live zone before the queue, and `config` asks the
  zone served under the lock. Each of those types can be covered by a different rule of the name,
  because two deletions of a set get the same result that way. Review found the first version
  asking for one rule of every type. A sender in the IPv4-mapped form counts as its IPv4 address.
  The fuzz target `zone_update` holds `Zone::allows` to a second reading of two policies, and the
  change of every allowed update to the names and the types of its policy.
- The branch of opcode 5 is `crates/pipeline/src/update.rs`. `DnsService::handle` sends a request
  whose header carries opcode 5 there, after the rate limit and before `Message::parse`. The zone
  section decides first. A zone section of the wrong count or type gets FORMERR, and one of class
  ANY or NONE the REFUSED of a zone this server does not hold. A sender learns that a zone exists
  only where a rule of the covering zone names it: NOTAUTH below a held apex, and at the apex
  FORMERR for a record that does not read, or code 18 for a refusal. Every other sender gets the
  REFUSED of a name outside every zone, for a held apex and a zone without a policy too. Review
  found code 18 going to every sender at a held apex. From a sender that a rule names, an update
  over DNS over HTTPS, or outside the policy, is REFUSED with code 18. Over UDP the code goes
  without it, as the refusal of recursion does, because the source of a datagram can be forged.
- The answer is the header and the zone section, with the code and an OPT record where the update
  had one. RFC 2136 section 3.8 also lets a server copy every section back, which this server
  never does. An update that does not read gets the header alone, twelve bytes. Over UDP an
  answer is never longer than the update. A zone name that points into the header reads longer
  than it was written, and then the answer goes without the zone section. It keeps its OPT record
  where it has one, which carries the upper bits of a code such as BADVERS. The flags are QR and
  opcode 5, and the Z field of the update goes back clear (RFC 2136 section 2.2). An update that
  passes every check goes to the command applier (below).
- An update that passes every check goes to the command applier as a `pipeline::UpdateRequest`: the
  zone id, the update as `Update<'static>` (`Update::into_owned`), the sender, the transport, the
  deadline of the query, and a `pipeline::Reply` for the answer. `DnsService::with_updates` takes
  the query path's end of the channel, and `tadoru/src/updates.rs` holds the other end. That end
  sends each request to the command applier, one at a time and in order, on a blocking thread
  (`spawn_blocking`). It builds the command with `command::update_command`, and sends the answer
  through `Reply::send`. An answer is the code and what the server did (`UpdateAnswer`). Applied
  answers NOERROR and counts `applied`. Unchanged and repeated answer NOERROR and count `unchanged`.
  A refusal answers its own code and counts `refused`, and a failure answers SERVFAIL and counts
  `failed`. It drops a request that nobody waits for before it writes anything: its deadline passed,
  or its query is gone. The applier decides it again at two points: once it holds its lock, and just
  before the row (`ConfigManager::submit_update_while`). So a request that waited for the lock past
  its deadline writes no row and no transaction. Past those points, a late SERVFAIL can still come
  for an update that applies. The query path and the applier share the row of the query log and the
  count of `dns_updates_total` for each request, and they decide under one lock. Where the query
  goes while the update waits, the end that ends last writes the row and counts the update. A row
  with no answer for the client holds the applier's code, or SERVFAIL where the applier dropped the
  request. Where the deadline passes while the applier still holds the request, the row says
  SERVFAIL, and the count is left to the applier, which counts what it does. So the row says what
  the client was told, and the count says what the server did. Review found a late update counted
  `failed` beside a change that happened. It starts once `replay_and_publish` returns. The zones
  that an update publishes reach the query path through `ConfigManager::with_zones_commit`.
  `Reload::commit_zones` puts them and the designation in force with `DnsService::reload_zones`, and
  publishes the discovery report.
- Each request holds a place in the queue of its zone until it is dropped, wherever that happens,
  and a zone holds 64 places (`UPDATES_PER_ZONE`). The 65th update gets SERVFAIL at once. So the
  channel needs no bound of its own, and a send never waits. Review found a channel of 64 that one
  zone could fill, and places that a cancelled query gave back while its request still waited.
  The command applier runs one command at a time, so an update of another zone still waits
  behind the updates that came first. An update whose deadline passed before it is sent, that
  waits past the deadline, or whose channel has no receiver gets SERVFAIL. A code that is there when the
  query path wakes is the answer, even where the deadline passed meanwhile, because the change it
  reports happened. An update with an OPT record
  of an unknown version gets BADVERS and never reaches the channel. A service without a channel
  answers NOTIMP.
- `query_from` decides as the zone section above says (`08-zone-defaults.md`): the list of the
  zone's own `zone.toml`, and else that of `[zones]`. A sender outside it gets the REFUSED of a
  stranger, with no code and no result of a prerequisite, in `update::zone_verdict`. The address
  is read canonical: an IPv4 sender that a dual-stack socket gives as an IPv4-mapped IPv6 address,
  such as `::ffff:192.0.2.1`, is `192.0.2.1`. The question path reads it the same way
  (`update::in_query_from`), so a sender that a zone refuses questions is never a named sender of
  its updates. The row of the query log has `kind` set to `update`. The counters `dns_queries_total`, `dns_responses_total` and `dns_query_duration_seconds` count an
  update, and an update that does not read counts in `dns_malformed_packets_total`.
- RFC 6895 section 3.1 is `partial` in the RFC index from here: `Update::parse` and the policy
  refuse the types that name no record, a question type, OPT and the metadata types. The rest of
  the RFC is the registries of IANA, which this server has nothing to do with.

A zone takes no update until its `zone.toml` names a policy. Without one, an update gets the
REFUSED of a zone that this server does not hold (above), because no rule names its sender. A
sender that a rule names, inside `query_from`, gets Extended DNS Error 18, "Prohibited", for a
refusal by the policy.

```toml
# zones/home-arpa/zone.toml
name = "home.arpa"
kind = "primary"

[[update.allow]]
from = ["192.168.1.2/32"]          # the DHCP server
names = ["*.dhcp.home.arpa"]
types = ["A", "AAAA", "TXT", "DHCID"]
udp = true                         # Kea, ISC dhcpd and Windows DHCP send over UDP

[[update.allow]]
from = ["192.168.1.0/24"]
names = ["printer.home.arpa"]
types = ["A"]
udp = true
```

- `from` holds networks. The sender's address is the address of the client model, so an address
  that the PROXY protocol recovered counts where `proxy_protocol_from` trusts the sender
  (`08-encrypted-transports/07-proxy-protocol.md`).
- `names` holds names and patterns. `*.dhcp.home.arpa` covers every name below `dhcp.home.arpa`, and
  not that name itself.
- `types` holds type names, or `*` for every type.
- `udp` is `false` unless the rule says so. A rule without it accepts an update over TCP, DoT or DoQ,
  where a reply has to reach the sender before the update arrives (ADR-071). An update over DoH is
  refused: the address of its sender can come from a header of a proxy, which is a claim and not a
  handshake.

Every record of the prerequisite and the update sections must be covered by a rule whose `from` holds
the sender. A prerequisite reads the zone, so it is held to the `from` and the `names` of a rule. It
is not held to `types`: the standard update of a DHCP server (RFC 4703) asks "name not in use", which
is class NONE and type ANY. A rule of address types must still take it. A deletion of every set at
a name needs a rule of that name, and each type that the name holds must be covered by a rule of
that name. The SOA and the NS set at the apex do not count, because that deletion keeps them. The
types are read from the zone that the check reads, before the update.

A rule by address never covers the SOA or the NS set at the apex, whatever `types` says. Phase 12
brings rules by key name, which can.

A DHCP server writes a DHCID record ([RFC 4701](https://datatracker.ietf.org/doc/html/rfc4701))
beside an address. The record marks the name as the name of that server.
[RFC 4703](https://datatracker.ietf.org/doc/html/rfc4703) gives the procedure. This build holds a
DHCID record and never reads inside it, which is all that a DHCP server needs.

A DHCP server sends its updates over UDP. Kea's DHCP-DDNS sends over UDP alone, and ISC dhcpd and
Windows DHCP send over UDP first. So the rule of a DHCP server needs `udp = true`. The cost is the one
that ADR-071 names: a sender that forges the address of the DHCP server can write the names that the
rule covers. The example narrows the rule to one address and to the names under `dhcp.home.arpa`,
which keeps that cost small.

### Aging

```toml
[update.aging]
no_refresh_interval = "7d"
refresh_interval = "7d"
```

Aging follows a common model: a no-refresh interval, then a refresh interval, and a sweep only
after both (ADR-156). Aging is on where `zone.toml` holds `[update.aging]`. Each interval is 7 days
by default, from 1 hour to 365 days.

- A record that an update adds as new carries the time of the update. That is its refresh time.
- A record with no time is static and never ages: a record of the master file with no mark, and a
  record that the API or ACME added. A record with a valid `;refreshed=` mark ages, whoever wrote
  the mark. A rollback and a restore take the marks of the files that they put back.
- An update that adds a record that the zone already serves refreshes it, where the record has a
  time. A delete and an add of the same record is a refresh too, not a change, and it moves no
  serial. Within the no-refresh interval a refresh writes nothing. So a DHCP server that renews
  every hour writes one transaction a week, not one an hour. A repeat add with another lifetime is a
  change, and it writes a transaction at once.
- The records of RFC 4703 at one name age as one group: A, AAAA, PTR and DHCID. A refresh of any of
  them, or a new one added with a time, moves the time of each one that has a time. That holds where
  the newest time of the group before the new adds is out of the no-refresh interval. A DHCP server
  refreshes the address and never the DHCID beside it, and without the group the DHCID ages out
  first. Every later update of that name then fails its prerequisite "DHCID matches". A record of
  another type at that name ages alone.
- Once an hour, the server removes each group and each lone record that is past both intervals, in
  one transaction. It never removes an address of an NS target of the apex inside the zone, glue
  that a delegation names, an NS record at the apex, or the SOA.
- Where aging is turned on or an interval changes, no record is removed for one refresh interval.
  A rollback, a restore, a remake and a cut of the journal also give one full refresh interval,
  because nothing records how far they took the times back. A zone also gets a grace where it took
  no refresh for a while. That is where the server was stopped, the zone was frozen, stopped, at its
  files or listed, or the clock of aging was held. The grace is as long as that, at most one refresh
  interval.
- A DHCP server must send an update on each renewal, and the refresh interval must be longer than
  the time between two renewals. The manual says both.

The refresh time is kept in the journal, and the checkpoint writes it into the master file as the
comment `;refreshed=<time>` after the record (ADR-069).

## Design

### The path of an update

1. `DnsService::handle` in `pipeline` reads the opcode from the header, after the rate limit and
   before `Message::parse`. `Message::parse` refuses an A record with no data, which every delete of
   class ANY carries. `handle` drops a packet that does not parse, without a reply. So opcode 5
   goes to `dns_proto::Update::parse` instead. `pipeline` then finds the zone of the zone section,
   which decides before the format of a later record does. Where the update reads, `pipeline`
   checks the policy and the transport. A refusal goes back at once. An update that does not read
   gets the header alone, twelve bytes, which is no amplifier: the update held twelve at least.
2. It sends an `UpdateRequest` over a channel to the binary: the zone id, the parsed update, the
   sender and the transport. `pipeline` cannot depend on `config`. The cache routes have the same shape,
   in the other direction (`06-advanced-cache/04-cache-api.md`).
3. The binary submits a command: origin `DynamicUpdate`, payload `ZoneUpdate`. The command applier of
   `config` takes the lock of the zone. It checks the policy again, against the configuration that is
   current under the lock. An operator can narrow or remove a rule while the update waits in the
   queue. The check of step 1 only saves the queue from updates that cannot pass. The payload
   carries the sender and the transport for it. DNS over HTTPS is refused first, then the rules
   (`Zone::allows`), and then a stopped zone, in the order of step 1. A refusal answers REFUSED, and
   its row records it. The answer carries no code 18, because the channel brings back the code
   alone. The query path answers a frozen zone before the queue, with code 18 and the text `zone
   frozen` (`06-freeze-thaw.md`), so only a freeze that lands while the update waits meets the
   refusal of the applier. The steps before the row, the remake of a missing journal and the read
   of the held zones, do nothing for an update that the policy refuses. Then it checks
   the prerequisites against the zone at its head, applies
   the update, and compiles the result. It then builds the whole set of zones with the new zone in it. `Zones` holds each zone as an
   `Arc<Zone>`, so the new set shares every unchanged zone of an operator with the live one. A
   copy of every zone per update costs 150 MB at the budget of one million records. The zones this
   build serves itself are made again. `Zones::with_zone` builds that set: it puts the new zone in
   place of the old, keeps the order and what the set serves, and runs every refusal of a set. It
   refuses a zone this build serves and an id the set does not hold, because a zone comes or goes
   with a generation.
   It runs the checks across the zones of a set on that set, such as an MX target in another zone
   that became an alias. It also runs the checks across files that a generation runs, because an
   update changes no file and makes no generation: a `[[forward]]` must still sit at or below a cut
   (ADR-067). A stub inside a primary zone must still sit at or below a cut (`07-zone-types.md`). Each ACME challenge owner must
   still be writable (`09-acme-dns01.md`). A change that breaks one is REFUSED. The command applier
   runs one command at a time, so no other change moves the set between the check and the append.
   Where the process holds the serial witness, the serial counts from the row of the apex, and
   an SOA that the update sends is judged too. The row is written and synced right before step 4
   ([The Serial Witness](../12-zone-replication/01-serial-witness.md), task 11).
4. It appends one transaction to the journal and calls `fsync`.
5. It publishes the new zone to the query path, and records the outcome of the command.
6. The code goes back over the channel, and `pipeline` writes the response.

The response waits for step 4. An answer of NOERROR is a promise that the change is on disk.

The request carries the deadline of the query. An update still waiting for the lock at the deadline
is dropped from the queue, and the client gets SERVFAIL. The queue of each zone holds 64 updates, and
an update past that gets SERVFAIL at once.

### The update in `dns-proto` and in `zone`

`dns_proto::Update` holds the zone, the prerequisites and the update records, each with its class.
The rules of the two tables live in `zone`, which is pure.

`dns_proto::Update::parse` reads the message by the rule of each section and class
(`crates/dns-proto/src/update.rs`). The class decides the kind, so a record of class ANY can never
carry data:

- `Prerequisite` is `InUse` (ANY, ANY), `Exists` (ANY, a type), `NotInUse` (NONE, ANY), `Absent`
  (NONE, a type), or `Holds` (the class of the zone, a record).
- `UpdateRecord` is `Add` (the class of the zone, a record), `DeleteName` (ANY, ANY), `DeleteSet`
  (ANY, a type), or `DeleteRecord` (NONE, a record).
- The reader refuses each rule of the format that the RFC answers with FORMERR, as a variant of
  `ProtoError`: a zone section of other than one entry or of a type other than SOA; a record of
  another class; data where the class carries none; a prerequisite or a deletion with a lifetime;
  and a type that names no record where a record is added or deleted. Those types are the ones
  from 128 to 255, such as TSIG, TKEY, AXFR and ANY, and the reserved 0 and 65535 (RFC 6895
  section 3.1), the types a zone file refuses too.
- The data of a record reads strictly, as the generic form of a zone file reads it. Data of a known
  type that does not read as that type is a format error, where an answer from upstream keeps it as
  opaque bytes. An update writes into a zone, and a zone holds no record that its reader refuses.
  So an add of data that breaks a rule of its type, such as a CAA with a reserved flag, is a format
  error too, `UpdateBreaksRule`. The fuzz target `zone_update` found such a CAA in a zone whose
  export did not read back. A condition or a deletion that names such data reads, because it matches
  no record: the condition fails with NXRRSET, and the deletion changes nothing.
- A zone section of class ANY or NONE names no zone, and its own variant, `UpdateZoneClass`, is
  answered with the REFUSED of a zone this server does not hold, not FORMERR. The reader stops at
  it, before a record can give FORMERR first.
- A prerequisite of the zone class on a type that names no record, such as AXFR, has no data to
  read. RFC 2136 section 3.2.3 compares its set, which never exists, and answers NXRRSET. So the
  reader takes it as `Exists` of that type, which fails the same way, and leaves its bytes unread.
- `Update` keeps its fields private, and `Update::parse` is the one way to make one. So every update
  that `zone` gets holds these rules.
- The lifetime is checked on the word of the wire. A word with its top bit set reads as a lifetime
  of zero (RFC 2181 section 8), and a prerequisite that carries one still carries a lifetime.
- The additional section and EDNS read as `Message` reads them, so the answer can echo EDNS and
  carry Extended DNS Error 18.
- A name outside the zone is NOTZONE, which needs the zone, so `zone` decides it. A message with a
  format error and a name outside the zone is FORMERR here, where RFC 2136 checks the records in
  order and can give NOTZONE first. Either code tells the sender that the update is wrong.

The rules of the two tables, against a zone:

```rust
impl Zone {
    /// Check the prerequisites and apply the update records, all or nothing.
    pub fn update(
        &self,
        update: &Update<'_>,
        scheme: SerialScheme,
        now: SystemTime,
    ) -> Result<Applied, UpdateError>;
}

pub struct Applied {
    /// The zone after the update.
    pub zone: Zone,
    /// What changed, for the journal. Empty for an update that changed nothing.
    pub change: Change,
}
```

`UpdateError` maps to the code of the response: `OtherZone`, `BuiltIn`, `NotZone`, `NxDomain`,
`YxDomain`, `NxRrset`, `YxRrset`, `TooManyRecords`, `SignedType`, `Broken(ZoneError)` and
`Unreplayable`. A fuzz target holds `update` to the rule that a failed update returns no zone at all.

What is built (`crates/zone/src/update.rs`):

- `Zone::update` takes the scheme of the serial of the zone and the time, `now`, for the serial.
  Aging reads the clock of aging instead (ADR-156), in its task.
- `UpdateError` has no `FormErr`, which the plan listed: every format rule is a refusal of
  `Update::parse`, so the update that `zone` gets has none. It has five variants that the plan did
  not list. Four are answered REFUSED. `OtherZone` is a zone section that names another zone than
  this one. `BuiltIn` is a zone that this build serves itself. `TooManyRecords` is the bound of
  1,000. `SignedType` is an add of a type that a signer makes, which a zone file never holds. The
  fifth, `Unreplayable`, is SERVFAIL, because it is a defect of this build rather than a refusal of
  what the update asks: a change that does not replay onto the zone before. `UpdateError::rcode`
  gives the code of each, and the command applier files `Unreplayable` as `Failed`.
- `Change` lists the records removed and the records added, each counted by its owner, type, data
  and lifetime as written. A record deleted and added again the same is in neither list. A new
  lifetime is a removal and an add. `Change` also lists the records that leave and join the list of
  records turned off (`off_removed`, `off_added`), which an update leaves empty.
  `journal::Transaction::change` writes the flag of each record from the four lists
  (`07-zone-types.md`). The times of aging join it as `Change.times` (ADR-156).
- The prerequisites read the records that `Zone::holds` gives, the records of the cuts and their
  glue included, and an ANAME counts as a record of its owner. The rule of a CNAME beside data reads
  an ANAME as data too, so a CNAME added at an ANAME owner is ignored, as section 3.4.2.2 ignores
  one beside data.
- An add of data of length zero is taken where the type has no form of data of its own, because
  the generic form `\# 0` writes such a record and a zone file reads it.
- The conditions that hold records are gathered by name and type and compared last, as sets of
  their canonical data.
- Two records of a set are the same where their canonical data is, as `Zone::read` decides for a
  duplicate. So an add of a record the zone holds keeps the zone's record as written, and gives the
  set the lifetime of the add. An add that differs in the case of a name alone is no change. A
  deletion and an add in another case, in one update, is a change, and the file takes the case of
  the add. A WKS record replaces the one of the same address and protocol, as section 3.4.2.2 says.
- An update whose zone section names the zone in a class other than IN is `OtherZone`, because every
  zone of this server is of class IN. An update of a zone that this build serves itself, such as the
  empty `home.arpa`, is `BuiltIn`. The update rebuilds a zone as an operator's, and that one would
  lose its own answers.
- Each set keeps an index by canonical data while the changes apply, and the lifetime of the last
  add reaches the whole set. So an add or a deletion costs one lookup, an add of WKS the size of the
  group of its address and protocol, and a set of 100,000 records with 1,000 adds is no quadratic
  walk. `Change` compares only the owners that a change of the update section reached, each
  against a copy taken before its first change. It lists the removed records in the order of the
  zone and the added ones in the order of the zone after, so one update gives one `Change`.
- The zone after the update goes through `Zone::compile` and `Zone::check_targets`, the checks of a
  zone file. A failure is `Broken`, and the zone before stays. The checks across zones, such as a
  `[[forward]]` that a new cut moves, belong to the command applier.
- A SOA add must be ahead of the serial of the zone before the update, as well as of the SOA it
  replaces. Two adds that each step less than half the space can add up to more, which leaves the
  serial behind where it started (RFC 1982 section 3.2). The second add is ignored then.
- An update that changes the zone and leaves its serial where it was moves the serial by the scheme
  of `08-zone-defaults.md`, and the SOA it replaces is in the `Change`. An update that sets a serial
  of its own keeps it. An update that changes nothing keeps the serial. "Changes" reads `Change`
  rather than compares the zone before and after, so a set deleted and added again in another order
  is no change. The zone after is the `Change` replayed onto the zone before, so an empty `Change`
  gives the zone before, order included.
- `Zone::replay` (`crates/zone/src/replay.rs`) applies one transaction of the journal, of kind
  change or freeze, to a zone. Every record is of class IN, and an added record is of a type that a zone file
  holds: not OPT, a meta or reserved type, or a type that a signer makes, by the rules the reader of
  a zone file uses: `not_record_data` for OPT, meta and reserved types, and `made_by_a_signer` for
  the types that a signer makes. The serial moves ahead by RFC 1982, from the serial of the zone to
  the serial after. Each removed record must be in the zone as written, as `Change` counts a record:
  its owner in its case, its type, its data and its lifetime. Each added record must be new to its
  set. A record of a set keeps its place, and an added one goes after the others. `Zone::update`
  builds the zone after the same way, by replaying its own `Change` onto the zone before, so the
  replay of the journal gives the zone that the update served, set by set in order. It puts back
  only the owners that a change of the update section reached, from the records it kept before their
  first change, and every change of the update section that changes the records of an owner goes
  through one accessor that keeps them first, while the replay changes its sets through a type of
  its own (`Replaying`), so a zone of 100,000 records is not copied twice. Where a `Change` does not
  replay, the update fails with `UpdateError::Unreplayable`, with SERVFAIL, and nothing is
  journaled, because the start could not replay it. A record that an update deletes and adds back
  unchanged is in no `Change`, and it keeps its place. Review found it moved to the end of its set,
  which a replay could not follow. The fuzz target `zone_update` writes the `Change` of every update
  it applies as a transaction, reads it back from the bytes, replays it onto the zone before, and
  holds the result to the zone after, record by record as written. It also holds that the same
  transaction onto the zone after is refused. A transaction that does not fit is a `ReplayError`,
  and the zone before stays. A freeze replays as the same zone (`06-freeze-thaw.md`). A thaw and a
  base are refused, because no replay crosses a base. A transaction carries a flag for each record.
  An update writes Deleted and New alone. A record turned off, turned on, deleted while off or
  added off moves between the records and the list of records turned off, as `07-zone-types.md`
  says, and the replay refuses a flag that does not fit the zone (`ReplayError::NotOff`,
  `OffSoa`). A refresh time waits for the task that writes it. `Zone::with_records` rebuilds a zone from records for both,
  with its ANAME sets, the warnings about its files and its policy.
- `Zone::replay_all` (`crates/zone/src/replay.rs`) replays a run of the journal and builds the zone
  once. Each transaction gets every check of `Zone::replay` but the rules of a zone, in the same
  order, at the cost of its records. The sets (`Replaying`) and the list of records turned off carry
  over the run. A set drops the gaps of its removals where they outnumber its records, and an empty
  set or owner goes, so a long run holds the zone and not its history. The list keeps the index of
  its keys for the run, built again after a compaction of the list, and the build of the zone at the
  head reads the list once more. The serial comes from the SOA at the apex of the sets
  (`Replaying::serial_at`). The rules of a zone, the compile, `with_off` and `check_targets`, run
  once, on the zone at the head. On any refusal, on an apex with no SOA or two, and on a zone at the
  head that breaks a rule, it replays one by one, so every error is the error of `Zone::replay` at
  the same transaction. There is one difference, for a journal that this build did not write. A run
  where one transaction breaks a rule, and a later one mends it, replays to the mended zone, which
  keeps every rule. The replay one by one refuses the first transaction. An update builds the zone
  after it with the rules, so a journal of this build never holds such a transaction. Such a journal
  comes from a build with looser rules, after an upgrade, or from another writer: a checksum guards
  the frames, and nothing authenticates them. The mended zone comes only where the whole run folds.
  Any refusal judges the run one by one, which stops at the first break. The maintainer chose this
  on 2026-10-20 over a second copy of the rules, which would check what each transaction touches.

`update` builds a new `Zone` from the old one and the change. A zone of 100,000 records costs a copy
of its maps per update. The benchmark of this task measures that cost, and a persistent map is the
answer where the number is too large for a DHCP server.

### The journal (ADR-070)

`STATE_ROOT/zones/<zone-id>/updates.jnl` starts with a header. It holds a magic value, the id of the zone
and a random id of this journal. It also holds the sequence number and checksum of the transaction
before its first frame. Each outcome row of the ledger records the journal id beside the sequence number.

The ledger records for each journal id its zone, its header base, its first revision, its link and
whether its file is in place (ADR-079). It records the zones that each command writes to. A journal
that replaces another names it in its header and in the ledger. A cut keeps the frames up to a
point, with their sequence numbers and checksums, and so keeps the numbering of the journal it
replaces. A remake keeps no frame and starts a numbering of its own at 0. A pair of a journal id and
a sequence counts for a journal where it names that journal. It also counts where it names a journal
replaced through cuts alone, at or below each cut point. Every reader of the marks holds a mark by
that rule.

The anchor of a zone is the point that the files of the running revision hold:

- Where the revision marks the zone, the anchor is the base mark.
- Where the revision neither marks nor lists the zone, the anchor is the header base of a journal
  made under the revision. It is the one that no link from another such journal reaches. Of several
  with no link between them, the file's journal wins, or else the last one recorded.
- Where the revision lists the zone, the anchor is the header base of the last remake made under
  the revision.

A zone with no anchor, listed or not, keeps the rule of ADR-078. The chain starts at the journal of
the anchor and follows each link out. A header link counts only where the ledger records no link out
of the journal it names. It also needs no link of the ledger into the journal of the file, and no
circle with the links of the ledger, which is the rule of one link in of ADR-079. The last journal
of the chain is the current journal of the zone. Its floor
is the point it starts from over the files. The floor is the header base of the last remake in the
chain after the journal of the anchor, or else the anchor. The file of the zone is `updates.jnl`,
never `updates.jnl.new`. A missing file is one that is not there, where `zones/` and the directory
of the zone are each a directory or absent. A link to a directory counts as a directory. An absent
directory of the zone, or an absent `zones/`, makes the file missing. Such a file is not a reason
that names no zone. A link to nothing, or a name that is not a directory, in place of either makes a
file that does not read. A file also does not read where it cannot be opened or is damaged, or where
it belongs to another zone. A missing file, and a file whose header is cut short, end at the floor.
Where the journal is not lost, a missing file reads as a journal that holds nothing past its floor.
Where the ledger records the current journal in place, a header cut short does not read. Where the
ledger does not record it in place, the header reads like a missing file. Where the ledger can be
read and the journal is not lost, the start moves it to `updates.jnl.torn`, whatever the marks. A
listed zone with no anchor keeps the rule of ADR-078. The ledger refuses a link between journals of
two zones, and the walk of a chain stops at a journal of another zone. The current journal is lost
where one of these holds:

- A pair that counts for it is past the end of its file. The pairs come from the ledger and the
  marks of the running revision. The point of the cut that made it, and a head of this process, are
  pairs too.
- Its file holds a journal outside the chain, or one that the chain replaced.
- Its file is missing or its header is cut short, the ledger records it in place, and a waiting
  command names the zone. That command is one that an earlier run left at `received`. A command that
  names no zone counts for every zone. `bound` does not read this rule.
- The file of the zone is missing, and the ledger cannot be read.

The start stops a zone whose journal is lost and keeps every file, and the applier refuses its
updates. `tadoru zone journal cut` keeps the readable frames, and `tadoru zone journal remake` keeps
none. Each runs with the server stopped and says what is gone. Where the file is missing and the
journal is not lost, the files hold every known transaction. The zone serves them, and the next
update that passes a check before its row makes the journal again as a remake. A generation marks
each zone in five cases:

- A zone with no anchor under the parent takes the rules of ADR-074, ADR-076 and ADR-077.
- A marked zone moves its marks to a current journal that reads and is not lost. That journal
  must hold each mark of the parent whose pair counts.
- A marked zone keeps the parent's marks where the current journal is lost, does not read, or does
  not hold such a mark.
- An unmarked zone whose current journal is lost or does not read keeps the anchor where the records
  match, and is listed where they do not.
- Any other current journal takes the first marking from its floor.

A rollback and a restore list each zone that the parent marked or listed, and each zone whose
journal is lost. A zone that never had a journal starts at 0. The prune writes the base that it
keeps. So "the last whole frame" always exists: it is the last frame, or the header where the file
holds none.

The command applier creates the journal, with its header, before the first transaction of any kind
that the zone needs: an update, a change through the API, an ACME challenge record, a rollback, a
freeze or a base. It also creates it at the first update policy of the zone. It syncs the file, the
directory of the zone and the `zones` directory before the zone accepts a change. So the first
answered update never sits in a file whose name the disk did not keep. The tasks of ADR-079 give it,
and the two journal commands, one order:

1. The new journal goes to `updates.jnl.new`, and it and the directory of the zone are synced. The
   directory above each directory made is synced too, and no directory is made through a link.
2. The ledger records it and its link. A journal command records its audit row there too, as
   `activated`. Only the run that records the journal writes the audit row.
3. The old file moves to `updates.jnl.replaced`.
4. The new one moves into place, and the directory of the zone is synced.
5. The ledger records it in place.

No append goes to a journal before the last step. A writer can find the current journal recorded but
not in place. Where `updates.jnl.new` holds it, the writer finishes the steps that remain. Where
`updates.jnl` holds it with a header that reads, the writer records it in place. Where no file holds
it, the writer reads it as a missing journal. A writer does this first: the applier before its
check, and a command before its refusals. It then reads the zone again before it acts. The applier
finishes a `.new` first (`finish_journal`), with `updates.jnl` as the file of the chain and never
the `.new`. It records in place a journal that `updates.jnl` holds in `bound`, after the checks of
the file, with an anchor or without one, so an update that `bound` refuses records nothing in
place.

After the header, the file holds transactions, each written whole:

| Field           | Size     | Holds                                                     |
| --------------- | -------- | --------------------------------------------------------- |
| Length          | 4        | The octets after the length check, the checksum included  |
| Length check    | 4        | The first four octets of the `blake3` digest of the length |
| Kind            | 1        | Change, freeze, thaw or base                              |
| Sequence        | 8        | One more than the transaction before                      |
| Serial before   | 4        | The SOA serial that the change starts from                |
| Serial after    | 4        | The SOA serial after it                                   |
| Time            | 8        | Seconds since 1970 in UTC                                 |
| Command         | 16       | The first 16 octets of the `blake3` digest of the command id, which makes a retry safe |
| Removed         | variable | A count, then each record in wire form without compression, and a flag: deleted, turned off, or deleted while off (`07-zone-types.md`) |
| Added           | variable | A count, then each record with its refresh time, and a flag: new, turned on, or added as off (`07-zone-types.md`) |
| Notes           | variable | Only in a frame with a note: a count that is not 0, then each record in wire form, the length of its comment in 4 octets and its octets, and its expiry time in 8 octets, seconds since 1970. A length of 0 is no comment and a time of 0 no expiry time (ADR-334 point 4) |
| Checksum        | 32       | `blake3` of every field before it (ADR-037)               |

A frame with no note has no section of notes, so it is the frame of a build before ADR-334, octet
for octet. A section with a count of 0 is damage, and so is a comment that is not the text that the
reader of a zone file keeps as it stands: text with no space, tab or CR at either end and no line
feed. So is an expiry time past the range of a `;expires=` mark. The replay judges what the notes
say (`11-console-parity/01-zone-editing.md`, "The notes in the journal").

The format lives in `zone`, as a pure writer and reader of bytes. The file belongs to the command
applier in `config`, which opens, appends and syncs it.

What is built (`crates/zone/src/journal.rs`, `crates/config/src/journal.rs` and the ledger in
`crates/state/src/control.rs`):

- The header is the magic `TADORUJ1`, the zone id with its length and padded with zeros to 40
  octets, the 16 octets of the journal id, the base sequence and its checksum, a flag with a point
  and the journal replaced, and a `blake3` checksum of all of it. Every header has the same 162
  octets, so no flipped octet can move where its checksum is read. The design names no checksum of
  the header. Without one, a flipped octet of the base would move every sequence number after it.
  Review found a flipped length of the zone id that made a whole header read as short.
- The flag says how the journal replaces another (ADR-079), as `Header::replacement`. Zero is the
  first journal of a zone, with zeros after it. One is a cut: it names the journal it cuts, which is
  not the id of zeros. Two is a remake: its point is 0, and it names the journal it replaces or the
  id of zeros for none. Neither names the journal itself. No journal has the id of zeros as its
  own, because it names no journal, no writer makes it, and the ledger refuses it as the id of a
  journal. The reader reads any other header as damage. The fuzz target `journal_read` holds the
  reader to a second reading of these rules. Review of the remake found a crafted header with the
  id of zeros marked by a generation, appended to by an update, and named as the journal that a
  remake replaces, which the ledger refuses on every run.
- A remake is made with a base of 0 and a checksum of zeros, and a cut with the base of the journal
  it cuts. `record_replacement` holds those rules, and so will the writers of the cut and the
  remake. The reader does not, because the prune moves the base of any journal. `Journal::create` refuses a header that does not read back as it
  is. Review found the first version refusing a remake whose base the prune would move.
- A header that does not read is short where the file is shorter than a header. The command
  applier decides from the ledger and the generations what that means, as for a short frame.
  Another magic is another format. A header that fails its checksum, or whose fields are not ones
  this module writes, is damage, and the zone answers SERVFAIL as for a damaged frame.
- A record is written in wire form with every name in full and in its case. A refresh time of
  zero means none, and the type of a refresh time cannot hold zero.
- `journal::read` reads the header, then each frame, and stops at the first one that does not
  read. It says where and why: `Whole`, `Short` at an offset, or `Damaged` at an offset with the
  reason. A length that fails its check, a length that passes it and says a size no transaction
  has, a checksum that fails, fields that do not read, and a sequence number that is not one more
  than the one before are each damage. A frame is short only where its length and check are
  incomplete, or where its length passes its check, says a possible size, and asks for more octets
  than the file holds. The writer writes no frame past `MAX_FRAME`, 512 MiB with its length and
  check (ADR-168). It refuses a longer transaction as `TooLong` as soon as its encoding passes the
  bound, with nothing written, so an update that large gets SERVFAIL. The bound follows from the
  largest transaction that a writer of today makes: the records of the zone before and of the zone
  after, and the notes of the zone after, about 450 MiB in wire form at the most (the comment of
  `MAX_FRAME` adds it up, and a test holds its ratio of wire to text). The reader takes any length that four octets say, as every
  build did, so the frame of an older build reads as it did. The copy of a prune and the copy of a
  cut keep such a frame as the file holds it, because neither writes a frame again. No sequence follows `u64::MAX`, so
  behind a header base of `u64::MAX` every frame is damage of its sequence. A transaction reads
  only where writing it again gives the same octets, so a name compressed into a record reads as
  damage. The reader checks this record by record (ADR-171). It reads each record from a slice
  that starts at it, so a name can point at nothing before it. It writes the record again with no
  compression into a buffer of its own, and holds it to its octets. So it holds one record written
  again, and never a second copy of the frame. A frame reads, or is damage of the same kind, as
  when the reader wrote the whole frame again. The kinds come in their old order: a field that
  does not read, then the sequence, then the form. A test holds the two checks to each other.
  Whether a short frame is a torn append is the command applier's to decide, from the ledger.
- `journal::outline` reads a journal as `journal::read` does, and keeps no record. It decodes and
  checks each record, and drops it before the next one. It gives the header and the end. For each
  whole frame it gives a summary: the kind, the sequence, the two serials, the time, the command
  and the checksum. The summary also gives the length of the frame and how many records carry
  each flag. `journal::extent` keeps only the header, the last sequence and the end.
  `journal::decode` gives the outline and the records in one pass, for a replay. Each record pairs
  with the summary of its frame. The four readers run one loop and one check of a frame. So they
  refuse the same journals, with the same kind of damage at the same offset. A test and the fuzz
  target `journal_read` hold the three to the reading that keeps every record. The bounds of each
  frame come from the journal and never from the writer, whose bound a frame can pass. The readers
  that write nothing read the outline or the extent. They are the frozen journals of a restore,
  the chain and the marks of a generation, and the header and the freeze of a journal command.
  They are also the export, the serial of a rollback and the gauge. Each update reads the outline
  through `Journal::open`, and the place of a new journal reads the extent. The append and the
  wait of a thaw, the lost reading of a replay, the scans of the start and the triggers read the
  outline too. So do the recovery of the changes of records and the check of a hand edit. The
  replay of a start, of a generation and of a checkpoint reads every record and its outline in one
  pass (`journal::decode`). So does the build of the files of a checkpoint, which keeps its full
  reading. The head of a checkpoint and its check of a freeze read the outline, with the same
  refusals. So do the check of a thaw, the freeze and the mark of a thaw.
  The decision of a cut reads every record too. `Outline::state` gives the order of the marks
  (review JFFP-007 of the decoded size).
- The random journal id is the caller's to make, because `zone` takes no randomness.
- Each generation records `ZoneMarks` per zone whose journal it can mark: the zone id, the base and
  the head, each a `JournalMark` of the journal id, the sequence and the checksum. It also lists in
  `unmarked` the zones whose journal it cannot mark (ADR-074). The command applier reads both with
  `config::journal::marks` when it makes a generation, with the running generation as the parent. A
  rollback and a restore put back the files of another generation, so their generation lists each
  zone that the parent marked or listed, and each zone whose current journal under the parent is
  lost (ADR-079, `lost_under`), and takes no first marking. A ledger that cannot answer over a
  missing journal of a zone whose directory is there counts as lost. A restore submits
  `Payload::Adopt` over the generation that it put back, so it reads the same way. A journal of a
  zone that the parent does not hold is listed, empty or not, because no journal is made for a zone
  that does not exist. This covers a zone made again over a kept journal, a generation made where no
  generation is running, and a rollback whose running record cannot be read. Otherwise, where the
  parent marked the journal, the marks move along the chain under the parent's base mark (ADR-079).
  The base moves to the floor of the current journal, and the head to its last whole frame. The file
  must hold the current journal, which is not lost, and hold the floor and each mark of the parent
  whose pair counts, each with its checksum. So a cut below the head mark moves the head to the cut,
  and the base stays the floor, a mark in the journal that was cut. A remake moves the base to its
  header base. A journal that is lost or disagrees keeps the parent's marks, and so does a ledger
  that cannot give the chain or the pairs (`ChainReading`, which the command applier builds as the
  start does). A zone that the parent listed stays listed until its journal binds to the files
  again. A checkpoint, a thaw or a remake under the revision that lists it binds it (ADR-079). So
  does a rollback or a restore that records its own marks. A journal that holds no transaction past
  the base of its header gets that base as base and head, because it replays nothing, where nothing
  knows a sequence of its id past that base: the ledger's highest sequence, or the place in a head
  of this process, which can be the only witness where the outcome of an update was not written
  (ADR-077). An append that failed is no witness of its own, because `Journal::append` cuts the file
  back where it can, and the head of the zone keeps the place the journal held before it. A journal
  known past its base can be the old journal cut to its header, whose transactions can come back and
  move the marks forward, so it takes the rules of a journal with history below. A ledger that
  cannot be read counts as knowing more. After a restart, where the parent holds the zone but
  neither marks nor lists it, and the ledger records no sequence of its id past the base, nothing
  tells hidden history from an empty journal, and the journal is marked as empty. In the same
  process, an append that failed after it wrote a whole frame and could not remove it, followed by a
  cut of the journal to its header, can be marked as empty under the same conditions, where no head
  knows a sequence past the base either. A journal that no parent marked or listed gets the base of
  its header and its last transaction, where the records and the apex of the zone match the
  parent's. It was made since the parent, onto those records, which is the ordinary first marking
  because an update makes no generation. The ledger must also say that the applier made the journal
  while the parent was served (`ControlStore::first_revision`, ADR-076). A journal made before the
  parent, missing when the parent was made and back since, holds history of other records, and it is
  unmarked. So is a journal made after the publish of a generation did not return, before the next
  generation published: the live snapshot still served the revision before the parent, whose records
  can differ from the parent's. So is a journal whose first revision the ledger does not hold or
  cannot read, and one whose first revision is past the parent's, which no ordinary path makes.
  These rules hold for a zone with no anchor under the parent. A zone that the parent holds and does
  not mark, with an anchor under the parent, is marked by its chain first (ADR-079). A journal that
  is lost or does not read keeps the anchor as base and head where the records and the apex match
  the parent's, and lists the zone otherwise. A missing journal that is not lost records nothing,
  listed or not, because the files hold every known transaction. A ledger that cannot answer lists a
  zone whose journal is missing and whose directory is there. Any other journal takes the first
  marking from its floor, which it must hold, and a journal with nothing past its floor is marked
  whatever the records hold. So a journal made under the parent and missing when the next generation
  is made, which the ledger knows past its floor, is lost: the generation keeps its anchor, and the
  start replays the journal when it comes back. The records are every file of the zone but
  `zone.toml`, and the parent's apex comes from its generation. The rest of `zone.toml`, such as the
  update policy, changes no record and does not count. Any other journal with history is unmarked:
  under files put back, and under records or an apex that changed. For a zone with no anchor, a
  journal that is missing, damaged, of another zone or unreadable keeps the parent's marks or its
  unmarked entry. With neither, a missing journal and a header cut short record nothing, and the
  rest are unmarked. Under an unknown lineage, where no parent is read, a header cut short records
  nothing too, as a missing journal does. Every case that does not mark warns, but a missing journal
  with nothing to keep. A generation written before journals reads with neither list. Each
  generation reads every journal. The heads that the applier holds since the task of
  `Payload::ZoneUpdate` can replace that read, which no task does yet.
- `ConfigManager::submit_update` (`crates/config/src/command/updates.rs`) applies a
  `Payload::ZoneUpdate` under the lock of the applier, and `submit_update_while` applies one that a
  client still waits for. It is the one way in: `submit` refuses the payload, alone or in a batch,
  before it spends a revision. The steps: the ledger row without a revision, whose summary names the
  zone and one digest of the update and the transport, with no sender, as text or in the digest,
  because an IPv4 address in a digest is found by trying each of them; the operator's zone as the
  live pointer holds it; the policy of that zone, checked again under the lock with the sender and
  the transport of the payload; the zone held to its journal, before anything is decided against it;
  `Zone::update`; `Zones::with_zone` for the checks of a zone set and `cross_file::check` for the
  checks across the files, because an update makes no generation and nothing else runs them; one
  transaction appended and synced, in a journal made where the zone never had one, whose id the
  ledger records with the revision served after its file is written and before it moves into place
  (`ControlStore::record_journal`, ADR-076, ADR-079); the new zones published; and the outcome with
  its place through `finish_in_journals`. Where the ledger does not take that outcome, the applier
  tries once more, and then takes the place alone as the highest sequence of the journal
  (`ControlStore::record_highest`). With either, the update answers as applied, because it is
  synced, served and witnessed, as RFC 2136 asks, and it logs a warning. The recovery of the next
  start normally finishes the row from the journal by the command id. It can leave the row waiting
  where the scan of the zone is incomplete, refuse the start, or fail the row where another command
  holds the place. Where neither is written, the update answers SERVFAIL for a change that is on
  disk and served. That is the one deviation from RFC 2136 here: with no witness, a lost tail after
  a power cut reads as a torn append, which the start cuts, so the server says it did not apply the
  update. Every rule below reads the revision of the live snapshot, not the one the pointer of the
  generations names, because the rule is about the zone served. A mark is a journal id, a sequence
  and a checksum: the base of the header, or a whole transaction.
  The head this process appended is a digest chained over the whole encoded header and every
  transaction, because the checksum of a frame covers that frame alone. A head of an earlier
  revision still binds the journal: it must hold that head with the same digest. A journal is lost
  where it is missing, or differs from what is known of it: the head this process appended while
  that revision is live, the highest sequence of the ledger, or the head of the marks of that
  revision. A missing journal is lost where this process wrote it, where the revision marks it at
  all, or where the zone is listed as unmarked, because a new journal could not match what is known.
  A generation drops the head of a zone it no longer holds, so a zone deleted by one generation and
  made again by another is another zone. One batch that deletes a zone and makes it again keeps the
  head. A generation whose commit does not return drops no head, because the snapshot before it is
  still served: a zone it deleted takes updates until the next generation publishes, and a zone made
  again over a missing journal after it is refused until a restart. A writer of the journal in this
  process other than the applier makes a new revision first or moves the head, or the next update
  reads the journal as lost. After a restart the heads are gone, so a missing journal that no
  revision marks and no list names is taken as never made, and a new journal starts at zero, even
  where the ledger holds places of an earlier journal of the zone. A journal replaced by a header
  alone, with another id that the ledger does not know or with a base above 0, passes the same way.
  A replacement that holds transactions does not, because no revision marks them and the file holds
  none. The applier reads the marks of the live revision alone, where the definition under "The
  journal (ADR-070)" reads every kept generation: a journal that an earlier kept generation marked,
  missing under a zone deleted and made again, starts over at zero in the process too. The tasks of
  ADR-079 replace both with one reading of a lost journal, through the chain of the zone. A lost
  journal is refused with SERVFAIL until it comes back, or a cut or a remake replaces it. The zone
  served holds its journal in two cases alone: it is the zone this process published after its last
  append, while that revision is live, or it is the file of that revision, and the journal holds no
  transaction past the base of its marks, or past the base of its header where no revision marks it.
  Any other case is refused with SERVFAIL, whatever the update asks, a change that is no change and
  a prerequisite that fails included. The replay at the start makes those cases hold after a
  restart, because the start sets the head of each zone it replayed once the replayed snapshot is
  published. The check of each generation replays the journal and sets the heads too, so the cases
  hold after a change of the configuration. A zone listed as unmarked is refused with its own
  reason. A checkpoint, a thaw or a remake under the revision that lists it binds its journal to
  the files again (ADR-074, ADR-079). So does a rollback
  or a restore that records its own marks. Review found a guess from the serial defeated by a hand
  edit that moved the serial by one, a deletion answered NOERROR against a zone that lacked the add
  it deleted, and a journal made again with the same id and another frame passing. The answer is
  `Applied`, `Unchanged` (no transaction, no publish) or `Repeated`, or a failure: `Refused` with
  the code of the answer; `Failed`, SERVFAIL with nothing written; `Unsettled`; `Abandoned`, an
  update that nobody waits for any more, which writes nothing and gets no answer; or `Command`, an
  identifier that names a change of the configuration or a command that has not settled, or a
  failure of the ledger itself, whose row stays where it was. A refusal and a failure are written to
  the ledger as `failed`, with the code first in the reason, so a retry gets the same code. That
  holds for a failure of the server that would pass a moment later too, so a retry of it needs a new
  identifier. An identifier reused for another update, zone, origin or transport is refused. An
  append whose
  write to the disk fails is `Unsettled`: the disk can hold the transaction or not, so the row stays
  at `received` for the recovery by the command id at the next start, and the zone takes no further
  update in this process. A publish that does not return, such as a zones hook that panics, leaves
  the zone unsettled the same way. An append refused before any write is `Failed`. The head of this
  process is set once the publish returns. The publish goes through `Live::publish_zones` and the
  zones hook `ConfigManager::with_zones_commit`: the revision and every other part of the snapshot
  stay, the generation's `commit` does not run, and no reader of `Live::changed` wakes. Review found
  an update that ran the commit of a generation emptying the served certificate of an ACME source,
  and every update restarting the probes of the negative trust anchors. So an ANAME owner whose
  target an update changes follows at the end of its lifetime, not at once as after a change of the
  configuration. `hash_payload` hashes the whole update, the sender and the transport, so two
  different updates of one zone get two identifiers. The binary builds each command with
  `command::update_command`, whose identifier has a random 128-bit part. So two requests with the
  same content get two identifiers, and two transactions never share a digest in the journal. The
  match in the ledger serves a resubmission of one command. A client that sends an update again
  sends a new update, which the zone decides again, its prerequisites included. RFC 2136 allows
  that, as an update is not idempotent. The serial moves by the scheme of `[zones]` in the active
  generation, read per update (`08-zone-defaults.md`). For an RFC 2136 update, each transaction
  holds its added records with no refresh time and its removed records as deleted, until the aging
  task. Before it decides, each update, one that changes nothing
  included, decodes the record of the live revision, and where the journal exists opens it with
  three syncs of directories and reads the whole of it. An update that changes the zone also copies
  the snapshot when it publishes. The benchmark task measures both. The channel of the binary
  hands each update to this method (`tadoru/src/updates.rs`).
- `ConfigManager::recover` finishes a command without a revision that the last run left at
  `received` where its transaction is in a journal: the append is the commit of an update, so a
  crash after it and before the outcome, or a publish that did not return, leaves a change that was
  made. Where such a command is left at `received`, it reads the journals under `STATE_ROOT/zones`
  (`updates::journaled_commands`) for those commands alone, a zone directory that is a link
  included, as the writer follows it. It syncs the directory of the zones and the one above it once,
  and each journal and its directory before it reads it, because a frame that the last run wrote and
  did not sync can be in the cache and not on the disk, and the ledger must not record a place the
  disk does not hold. The recovery decides each command by the scans of the zones it names
  (`Scan::complete_for`), by ADR-079. A command that names no zone, which only a command from
  before migration 5 is, waits for every zone. A reason that names no zone makes every scan
  incomplete: a directory of the zones that cannot be read whole, a link to nothing in place of the
  zones, marks of the running generation that are not known, or a ledger that cannot list the zones
  of its journals where a command names no zone. A command whose zones the ledger cannot give waits
  too. The scan of a zone is incomplete where its journal cannot be synced or read, its header is
  damaged or names another zone, it is damaged after its header, or its sequence is past what the
  ledger holds. It is also incomplete where a link to nothing stands in place of the zone or of the
  journal, or a name that is not a directory stands in place of a zone that is judged. The judge of
  each zone (`ConfigManager::scan_judge`) adds the reasons of ADR-079. With an anchor, the scan is
  incomplete where the current journal is lost (`journal::lost::lost`), or where its header is cut
  short and the ledger records it in place. With no anchor, it is incomplete where the file holds a
  journal and a pair that counts for that journal is past its end. The pairs are those of that
  journal, of a journal that it replaces through cuts at or below each cut point, and the point of
  the cut that made it, which decides. A link out of that journal does not count. The start reads
  only the pairs of the journal itself for such a zone, by ADR-078, so the recovery can keep a
  command of a zone that the start serves from its files. It is also incomplete where the zone is
  listed, and its last recorded journal is in place, has no link out, and is missing. A listed zone
  with no anchor and a header cut short is incomplete too, because the replay stops it. A zone with
  no directory is judged as a missing file where the running generation marks or lists it, or a
  waiting command names it. Where a command names no zone, every zone that the ledger records a journal of is judged
  that way too. A command of a zone whose scan is incomplete stays at `received`
  (`Recovered::waiting`), because a discard would deny a change that can be on disk. The places of a
  command come from the journals of its own zones alone (`Scan::places_in`), because an update
  writes the journal of its own zone alone. A copy of its transaction in the journal of another zone
  is no place of it. A file beside the zones is not a zone. A header cut short of a journal that the
  ledger does not record in place holds no transaction, because a create syncs its header before any
  append, so a crash during a create is the ordinary cause. A zone with no anchor that is not listed
  reads a header cut short as such a create even where the ledger records the journal in place, as
  the start does: ADR-079 says no more of it. A journal with no anchor that the
  running generation neither marks nor lists, such as one made while the publish of a generation did
  not return, is still read as never made where its file is missing, as ADR-079 accepts. A pointer
  or a record of the running generation that cannot be read keeps
  every such command at `received` too. So does a pointer that is gone where the store of the
  generations holds an entry named like a revision or cannot be listed: a listing that fails, a link
  to nothing, or a store that is not there. Each of these also stops the start, and no update is
  decided before that. The start refuses a pointer that does not read, and a pointer that is gone
  while the store of the generations holds an entry named like a revision or cannot be listed,
  before the recovery runs (`refuse_a_lost_pointer` in the binary). `recover` returns the error of a
  record that does not decode after its loop. The check of the running generation
  (`verified_current`) refuses a pointer to a revision without a record after the recovery. The scan
  reads the marks and the list of the running generation alone, after every staged command is
  settled. Where the scans of its zones are complete, the command finishes `activated` with every
  place it has, through `finish_in_journals`, before the discard of the other commands at
  `received`, and `Recovered::journaled` names it. A place that another command holds
  (`StoreError::PlaceHeld`, which names the journal), which only a journal changed by hand gives,
  writes the command off as `failed` with the reason. Any other failure of the ledger stops the
  start and leaves the command for the next one. A command that no journal holds is discarded with a
  reason that says so. The change of a recovered command is in the journal, and the replay at the
  start serves it.
- `ConfigManager::replay_journals` (`crates/config/src/command/updates.rs`) takes the snapshot of
  the running revision at the start and gives it back with the journal of each operator's zone
  replayed onto it. Each zone reads its journal after the base of its marks, or after the base of
  the header where the revision marks no journal, and replays the whole transactions past it with
  `Zone::replay_all`, which builds the zone once. A journal with history that no revision marked is replayed only where the ledger
  says it was made while this revision was served (ADR-076). One made under another revision, or one
  whose first revision the ledger does not know or cannot read, is not replayed onto these files. A
  journal that holds no transaction past its header needs no such witness, but the ledger and the
  heads must know no sequence of it past its base (ADR-077). In a zone that the revision does not
  list, a damaged frame is named as damage first, before the marks, the ledger and the end are read,
  because a damaged frame also cuts the reading short of the marks. Once the whole frames replay, a
  short last frame that nothing knows past is a torn append, and the start cuts it with
  `Journal::cut`. A header cut short in a zone that the revision neither marks nor lists is taken as
  a create that did not finish, because the header is synced before any append. Another cause can
  leave the same file, so the start keeps its octets: it syncs the file, reserves the first free
  name of `updates.jnl.torn`, `updates.jnl.torn.2` and on as a new empty file, renames the journal
  onto it, and syncs the directory. No earlier file moved aside is replaced. `journal::marks`
  records nothing for such a header where the parent neither marks nor lists the journal, so a
  reconcile before the replay does not list it as unmarked. Each cut is logged as a warning and
  named in `Replayed::cut`. The zones of `snapshot_of` are unchecked (`config::Unserved`). The stops
  for a journal go into that set, then the replayed zones together (`UncheckedZones::with_zones`),
  and the rules of a set run once, through `UncheckedZones::check`. A check after each zone could
  refuse a mixture of replayed zones and zones still at their files. Where no zone replays, the set
  at its files with its stops is checked the same way. So a set at its files that breaks a rule
  refuses the start, where the zone that breaks it does not replay. A zone that replays and breaks
  it is stopped by the passes instead. The checks of the zones across the files
  (`cross_file::check_zones`) then run on that set, as an update runs them. Each zone stopped for
  its journal counts by its name alone there. So does each replayed zone that the set does not keep,
  because the start stops it. Its files can lack a cut that a forward needs. The check of the
  generation replayed the journals too. So a refusal here comes from a change that the journal
  brought since, or from a generation that an earlier build checked against its files alone. Where
  either refuses, the replayed zones go in one at a time, in order, each checked with the zones kept
  before it. The pass runs again over the zones it refused
  until a pass keeps no zone, so a zone that needs a zone later in the order is kept once that zone
  is. Where the passes stall, the kept zones with every waiting zone but one are checked, one left
  out at a time, and the first such set that passes is kept. Updates can build zones whose replays
  need each other, one valid update after another, and those pass only together. Each zone still
  refused is stopped, with the reason of its last check, and the zone left out with the refusal of
  the whole set, which is the set kept with that zone. Where two zones each break a check of their
  own, a group of zones that need each other can still be stopped. `replay_and_publish` runs the
  checks of the zones again on the set that it publishes, whatever it replayed. A refusal there
  comes from no journal, because every replayed zone that breaks a check is stopped. It comes from a
  zone at its files, or from a name. The start refuses that set, as a check of the files alone does.
  A zone is also stopped where its journal is lost (ADR-079, the bullets on the lost reading
  below). So it is where its journal is missing while the revision marks it. It is also stopped
  where its journal is behind a link
  to nothing, does not open or read, or is damaged. Other stops are a journal that does not hold the
  marks whose pairs count, or its floor, and a transaction that does not replay. With no anchor, a
  journal that ends short of a sequence that the ledger or a head knows is a stop too. Each such
  zone is stopped, because its files are known to be behind its journal. A zone with no anchor
  that the revision lists as
  unmarked has its journal read, not opened, so nothing is written or cut. The zone is stopped
  where the journal is damaged, does not read, or belongs to another zone. So it is where the
  journal ends short of a sequence that the ledger or a head knows. Such a listed zone serves its
  files
  and takes no update where its journal is whole, torn at its end, or missing. So does a zone whose
  journal with history the ledger does not place under the running revision. In both, where the
  journal exists, it does so only where the ledger can be read. Neither the ledger nor a head may
  know a sequence past its end. Otherwise the zone is stopped (ADR-078). Nothing places those files
  against the journal: an edit of the records or a rollback after an update lists the zone. A stop
  there would hold at every start until a later task binds the journal again. Review found that
  stop. The files of such a zone can lack an answered update, which ADR-078 names.
  `Replayed::stopped`, `Replayed::at_files` and the log say why. `Zone::with_stopped` marks it with
  the reason. It keeps its name alone in memory: its id, apex, SOA, shape, origin and policy, with
  no record and no name. So a stopped zone at its files does not double the memory of a set. It
  never holds records again: `Zone::update` and `Zone::replay` refuse it, and a replay, a remake or
  a cut reads the zone at its files. The query path answers SERVFAIL for every name in it, an alias
  into it included. The designation of the resolver gives no address from it, and the check of
  rebinding reads a name in it as inside. That check reads a name under `resolver.arpa` in the
  built-in zone first, as the query path does. A DS question under it goes to it, and its ANAME
  owners are not flattened. A lookup of the flattening task that enters it fails. That lookup routes
  each name of its chain as the query path does, so a stopped zone at `arpa` fails no chain into
  `resolver.arpa`. The check of an update refuses an update over HTTPS first and then runs the
  policy. Only then does a stopped zone answer SERVFAIL, so it answers as a served zone wherever the
  policy decides. Such an update never reaches the command applier and writes no row. The log names
  the zone and the reason at debug level. The command applier still refuses an update of a stopped
  zone with the reason, for one that the pipeline let in before the stop. An answer from outside
  whose answer section names a stopped zone answers SERVFAIL with no record, whether the check of
  rebinding is on or off. The names read are the owner of each record, the target of each CNAME, and
  the target of each SVCB or HTTPS record, in AliasMode or ServiceMode, where the question asks for
  that type or for every type. The DNAMEs of the answer then rewrite the question and those targets,
  and each name they make in turn, as a client follows them. A DNAME that rewrites none of them does
  not count. The walk refuses where it reaches more than `MAX_CHAIN` DNAMEs or makes more than
  `MAX_CHAIN` names, and where a DNAME that it reaches does not read. A question of type ANY reads
  no CNAME target. Each name is routed as the query path routes it, with the DO bit of the client.
  For a client with CD set, the chain that a failure of validation holds is read the same way. The
  check runs as the answer leaves `ask_elsewhere`, on its cache-only path for RD clear, and on the
  answer that a chase out of a local alias reads. So it holds for a fresh answer, a cached or stale
  one, and one that the cache took before the zone stopped. The SERVFAIL keeps the source of the
  answer and its state of validation, and AD stays clear, because a SERVFAIL holds no data. A
  question of type CNAME reads no DNAME, which the scrub takes out of its answer and the cache never
  keeps. It reads the target of the CNAME at the queried name, and the owner of an SOA in its
  authority section, so a CNAME that a DNAME made into a stopped zone answers SERVFAIL, from the
  cache too. That holds for any CNAME whose target is in a stopped zone, which is stricter than the
  query path: a question for a local alias into a stopped zone gets the alias, because it is this
  server's own data. Review found each of these passing with the check off.
  `cross_file::check_zones` reads a stopped zone by its
  name alone, because its files can
  lack what its journal holds. A `[[forward]]` at its name and a `[[negative_trust_anchor]]` inside
  it are refused. A forward inside it is not. Its ANAMEs need no route, and `Zones::exit` ends a
  chain that enters it. So a stop never adds a refusal. The check of an update, the check of a
  generation and the start read a zone stopped for its journal that way. They read it so for the
  rules of a set and the budget too, on the set with its stops applied. So an update that names a
  host of such a zone holds at the next generation and the next start. A later cut or remake of the
  stopped zone is refused where the next start would then stop the updated zone. A zone held
  stopped whose journal replays is read with its replay in the check of a generation and in the
  check of an update. So is
  a zone whose head is `Unsettled`. Its journal can hold a whole transaction that the zone served
  lacks. An append that failed with an I/O error leaves that, and so does a publish that did not
  return. The set published keeps the zone that it serves of each. For the check of an update,
  `ConfigManager::held_replays` builds each such zone from the files of the running revision. It
  reads the files of that zone alone, each held to the manifest recorded for the revision, and not
  the whole set. A file of a held zone that does not match its record, a file in its directory that
  the record does not name, or a link in place of its directory fails the update with SERVFAIL
  before its row, as the maintainer chose. It leaves out the zone of the update, which takes no
  update while it is held. It reads the journal of
  each zone as the next start does, and writes nothing. A zone with nothing to replay is at its
  files. A zone that the reading stops for its journal counts by its name, as the check of a
  generation reads it. A read that says nothing of a journal fails the update with SERVFAIL. So does
  a ledger that cannot say whether the update has a row. That happens before the row of the update,
  as for a remake that fails (ADR-079), so the same identifier can be sent again. A refusal that the
  replays give without the update is none of the update's. The set published decides then, so a zone
  whose replay breaks a rule alone does not stop the updates of the other zones. The maintainer
  chose this. A second conflict that the update adds can hide behind the first refusal. It shows
  later, as a refused generation that names it, once the first is fixed. Nothing is read while no
  zone is held. Nothing is read either for an update that the applier refuses before its check. That
  is an update of a zone that this server does not hold, one that its policy refuses, or one of a
  zone that is held itself. While a
  zone is held, each update reads the files of each held zone and compiles it. It replays
  the journal of each, and runs the rules of a set on up to three sets. The first set holds the
  replays and the stops in place of the zones served. The second adds the update to it. The third
  puts the zones served back, and it is the set published. Where the first is refused, the set
  published with the update is the one set checked. Each set shares the zones of the one it comes
  from. The third takes each held zone back from the set served by its `Arc`
  (`Zones::with_zones_from`), so no zone is copied. The manager keeps the stop for every later
  generation of the process (`ConfigManager::keep_stops`), until a generation deletes the zone and
  the stop goes with it. Each such generation reads the zone as any other. It reads it at its
  replay, and by its name where its journal stops. It reads it at its files where it lists the zone
  or the zone has no anchor. The rest of the server starts.
  `ConfigManager::zone_states` gives the health report each zone that takes no update as its journal
  says. The first source that names a zone gives its reason. A zone is stopped where the snapshot it
  answers with holds it stopped. A zone is at its files where the revision lists it as unmarked and
  it has no anchor, or where the replay left it so. The replay leaves a missing journal in place so.
  So does an update whose check of a remake reads the missing journal as lost, or whose remake
  fails, each with its own reason, until the next update that passes the check, an update that
  `bound` accepts, or the next start. ADR-079 names the first and the last. An update that `bound`
  accepts ends it too, because the zone then takes updates. A finish of a `.new` that fails names
  it too. A zone is at
  its files too where it holds a head of an earlier revision than the one served, from an update
  or from the replay. A checkpoint or a thaw is the exception. Its revision marks the zone at the
  place of that head as both base and head, and does not list it. Then the files hold every
  transaction, `bound` accepts the next update, and the zone is not at its files. A zone is
  unsettled where an append or its publish did not finish. It stays unsettled after a later
  generation, because the head of an append that did not finish holds no revision, and the zone
  takes no update in the process either way. A zone that
  `bound` accepts leaves what the replay decided, and a later task that binds a journal to its files
  again ends the listing. `/api/health` names each in `zones`, `tadoru health` counts them, and the
  discovery report names a stopped zone of `tls_server_name`. No head is set by the replay. The
  binary calls `ConfigManager::replay_and_publish`, which replays, stops each zone of
  `Replayed::stopped`, publishes the snapshot where the revision is not live yet or where
  `Replayed::replayed` or `Replayed::stopped` names a zone, and then sets the head of each zone in
  the snapshot it published. The reconcile of the start can publish the revision first. Its check
  replays each journal that the generation places, and stops each zone known to be behind its
  journal, as every generation does. A zone that nothing places against its journal serves its files
  (ADR-078). The start publishes again what its own reading decided, with its writes. So the next
  update finds the zone served holding its journal, and no head names a zone that is not served. A
  zone that is stopped or at its files and has a head from an update before the replay gets an
  unsettled head at the same place, and a zone whose head is unsettled before the replay keeps it,
  so neither takes a further update in this process. All of it runs under the lock of the applier,
  so an update runs after the heads are set, or before the replay. In the second case the replay
  reads the journal and replays the transaction where the journal is placed against the files,
  leaves the zone serving its files without it (ADR-078), or stops the zone. Review found the start
  keeping the snapshot of the reconcile while the heads named the replay, then that order held by a
  test helper alone, and then an update between the replay and its publish taken away by the publish
  while its head stayed. The lost journal of ADR-079 is read as the bullets below on `lost` and
  `bound` say. The transaction that the start writes again (`pending.jnl`) is a task of its own. -
  The fuzz target `journal_read` reads its input in one of four modes, which the first octet
  chooses: as it is, sealed as one frame behind a valid header, as up to four valid transactions
  built from the input, or sealed as the fields of a header. So the readers of the fields see more
  than the seeds. It holds each stop to a second reading of the layout, and the built transactions
  to a reading that gives them back whole, octet for octet.
- The ledger records where each transaction of a command sits: migration 2 of `control.sqlite` adds
  the table `journal_places` (command, journal id, sequence), keyed by journal id and sequence,
  because one command can write to the journals of several zones. It also adds `journal_highest`,
  the highest sequence of each journal id, which stays when the rows of old commands go.
  `ControlStore::finish_in_journals` writes the state of a command and its places in one
  transaction: the state and the places it is given land together or not at all. A command finishes
  once, a place that another command holds is refused, and the highest sequence never moves down.
  `places_of` and `highest_sequence` read them. The places of a command go with it, and the highest
  stays. Both tables are STRICT and refuse an id of another length and a negative sequence. Review
  found the first version writing the place apart from the state, in columns of `commands` that one
  command could overwrite. Migration 4 adds `journal_first_revision`, the revision that was served
  when the applier made each journal id (ADR-076). `record_journal` writes it with the row of the
  journal (migration 5), and `first_revision` reads it. Its rows do not go with the rows of
  commands, and nothing deletes them. Every path that makes a journal records its id, or a journal
  with history that it made is listed at its first marking.
  The table is STRICT and refuses an id of another length and a revision below 1.
- Migration 5 of `control.sqlite` (ADR-079) adds three tables, all STRICT. `journals` holds for each
  journal id its zone, the base and the checksum of its header, whether it is a remake, and whether
  its file was put in place. A column `recorded` orders the rows by when the ledger recorded them.
  The anchor and the remake need that order ("the last one recorded"). Each journal that the ledger
  saw before is in place, with base 0, a checksum of zeros and no zone. It takes the order of its
  id, because the real order is not known. No column but `recorded` and `zone` has a default, so a
  writer that forgets `in_place` fails. `zone` is NULL only for a row from before the migration.
- `command_zones` holds the zones of a command, and goes with the command. `journal_links` holds
  the link out of a journal and into the journal that replaces it, with the point of a cut.
  `UNIQUE` on `replaces` keeps a journal to at most one link out, and the key on `journal` to at
  most one link in. A foreign key ties each link to the row of the journal that it goes into, with
  its remake flag. So a link cannot go into a journal that the ledger does not hold, and its flag
  cannot disagree with that journal. A check keeps the point of a remake at 0. A header can name
  a journal that the ledger never recorded, so `replaces` has no foreign key. The table refuses a
  link to itself and a link out of the id of zeros. A remake with no journal to replace has no
  link.
- `record_without_revision` takes the zones of the command and writes them in the transaction of
  its row. It refuses an empty list, so a command with no revision and no zone is one from before
  migration 5. The recovery reads commands with no revision alone, so a command with a revision
  needs no zone. A later command with a revision that writes a journal, such as a freeze, needs
  `record` to take zones too. `zones_of` reads the zones of a command.
- `record_journal` writes the row of a journal and its first revision (ADR-076) in one transaction.
  It refuses an id that `journals` holds. `record_in_place` records the file in place, and `journal`
  reads the row.
- `made_journal` makes the first journal of a zone in the order of ADR-079. `Journal::write_new`
  writes and syncs `updates.jnl.new`, `record_journal` writes the row, `Journal::place` moves the
  file into place and syncs the directory, and `record_in_place` records it. A step that fails
  leaves what the steps before it made, and nothing undoes it. A name in place of `updates.jnl` that
  holds no journal, such as a link to nothing, refuses the update before anything is written. Before
  its check, the applier runs `finish_journal` under the live revision. A `.new` that holds the
  current journal of the chain under that revision, out of place, moves into place after the old
  file moves to `updates.jnl.replaced`, and the ledger records it in place. Any other `.new` moves
  to `updates.jnl.replaced`, so no writer meets it again: a first journal left in `.new` under an
  earlier revision has no anchor after a generation, and the update makes a journal of its own.
  `finish_journal` reads the header of a `.new` alone to tell the two apart. A copy of a cut that
  a crash cut short can be as long as the journal it copies, and a read of it whole would hold
  every octet first (plan pass CBP-001). A journal that `updates.jnl` holds, recorded and out of
  place, is recorded in place by `bound`, with an anchor or without one, once every check passed. So
  no append goes to a journal that the ledger records out of place. A journal that the ledger does
  not record at all is read as the file holds it, as before. A crash after any step is finished by
  the next update, with a start between them or not. A torn `.new`, cut short before its row, moves
  aside the same way.
- `remake_missing` makes a missing current journal again as a remake, before the row of the update,
  so a remake that fails writes no row and answers SERVFAIL (ADR-079). The finish of a `.new` that
  an earlier writer left comes first (`finish_journal`), so a remake that failed or stopped after
  step 1 or 2 is finished or moved aside by the next update. The finish runs for every update of a
  held zone, and a finish that fails answers SERVFAIL with no row. Then a check that writes nothing:
  the zone is held, published, not stopped and settled, and its policy lets the update in, a
  condition that this design adds to the list of ADR-079; no `pending.jnl` is there, and no
  name that
  is not a directory, a link to nothing included, stands in place of the directory of the zone or of
  `zones/`; the ledger holds no row of the update; the zone has an anchor under the live revision,
  and its current journal is missing, in place or marked or listed, and not lost by the lost rule
  with the commands that wait at `received`. The pairs (`known_pairs`, which the start, `bound`, the
  recovery and the marks of a generation read too) include the highest sequence of each journal of
  the chain, a journal that the ledger places with no row of its own too. The remake has no frame,
  base 0 and a checksum of zeros, and replaces the current journal by a link. It goes through the
  steps of `made_journal`, and logs one line. Where the zone holds a head at the journal that the
  remake replaces, the head moves to the start of the new journal, which the zone that serves holds
  whole, so `bound` takes it
  ([The Serial Witness](../12-zone-replication/01-serial-witness.md), task 11f). Where a check
  fails, nothing is written, and the
  update takes the path of today: `bound` refuses a missing current journal of a zone with an
  anchor. The start serves the files of such a zone, marked or not, with the reason that the next
  update makes the journal again. The waiting commands that the check reads are every command at
  `received` with no revision, not only those that the recovery of this start kept, as ADR-079 says.
  An update of this process whose last write of its state failed then keeps the remake of a journal
  that the ledger records in place off until the next start, which is the safe side. A name that is
  not a directory in place of the zone holds no `.new`, and the update is refused for its own
  reason.
- `record_replacement` records a journal that a cut or a remake makes, with its first revision and
  its link, in one transaction. `Replacement` says which: a cut of a journal at a point, or a remake
  of a journal or of none. The ledger refuses a link out of a journal that already has one, and a
  link into a journal that it recorded before. It refuses a link between two zones, and a link of a
  journal to itself or to the id of zeros. It refuses a remake with a base or a checksum. A cut must
  keep the header base and checksum of a journal that the ledger holds, and its point is not below
  its base. A new journal with the id of zeros is refused. `record_journal_command` does the same
  for a journal command, with its audit row in that transaction: `activated`, so it waits for
  nothing, received and finished when it ran, and naming the zone. An identifier that the ledger
  holds is refused, and a refused link writes no row. The origin is that of the other commands of
  the command line, `Api` with the name of the user, so the audit shows the row and the prune of old
  rows, which takes the rows of updates, keeps it. A dynamic update as origin is refused.
- `ConfigManager::decide_remake` (`command/remake.rs`) decides a remake with the server stopped and
  writes no transaction. It reads the running revision as the start does, checked against its
  record. It runs `finish_journal` first, and records in place a current journal that
  `updates.jnl` holds and the ledger records out of place, both before its refusals. It records in
  place only a file whose reading is not damaged, which is narrower than the header that reads of
  ADR-079, so a damaged file is replaced rather than taken. Where either finished a remake, it
  answers `RemakeDecision::Finished`, before the refusals, only where the start does not stop the
  zone, so a remake damaged or lost since is made again. A zone with an
  anchor takes a remake only where `replay_one`, the reading of the start, stops it, so a journal
  missing and not lost is refused, because the next update makes it again. That reading writes
  what the start writes: it cuts a torn append and moves a header cut short aside. The decision
  takes the header that the start takes, a reading that is not damaged, so both build one chain.
  The count of transactions gone is the highest known pair that counts for the current journal,
  the cut point included as the lost rule reads it, less the sequence of its floor. Any command
  with a revision that is not settled refuses the remake. ADR-079 names a staged one. A received
  one is refused too, because a start writes it off first and the audit stays in order. A row with
  no zone is refused only where the file holds the journal under another zone, and otherwise the
  ledger records the zone of the remake on it. A zone with no anchor takes a remake whatever its
  journal reads, and the remake replaces the journal of the zone that the file holds, a damaged
  one included, where that has no link out. Otherwise it replaces the last journal that the ledger
  records for the zone, which has no link out, because a journal that replaces it is recorded
  after it in the same zone. Or it replaces none. A file of another zone names no journal of this
  zone, so a row with no zone is never taken through it. A file with a journal that the ledger
  records for another zone names none either, because the ledger refuses a link from it, and a
  header with the id of zeros does not read. The waiting commands are read after the reading of
  the start, so a ledger that fails there answers as unreadable first.
- `ConfigManager::make_remake` makes the remake that `decide_remake` decided, in the order of
  ADR-079: the new journal in `updates.jnl.new`, then `record_journal_command` with the journal, its
  link and the audit row in one transaction, then the old file to `updates.jnl.replaced`, the new
  journal in place, and its record in place. A crash after step 1 leaves a `.new` that no row names,
  which the next run moves aside before it makes the remake again. After step 2 or 3 the next run
  puts the recorded remake in place, and after step 4 it records it in place, each through the
  finish of `decide_remake`, with no second row. A start after step 1 reads the zone as before the
  remake. After step 2 and before step 3 it stops the zone, because the file holds the journal that
  the recorded remake replaced, and from step 3 on it serves it. Two cases differ. For a zone with
  no anchor whose old file is not in place when a generation runs, after a crash at step 3 or at
  step 2 where no file was there, the `.new` is no current journal under the new revision, with the
  server stopped too. The next run then moves it aside and makes a remake of its own, with a second
  row. A marked zone keeps its marks through the generation, and a zone whose old file is still in
  place has its recorded remake marked, so each finishes with one row. And an update after a start
  can finish the remake first: after a crash at step 2 the start stops the zone, the update finishes
  the remake and is refused for the stop, and the next start serves the zone. The next run of the
  command is then refused, because the start does not stop the zone. Nothing answered is lost either
  way.
- `tadoru zone journal remake <zone-id>` (`cli::remake_journal`) claims the state root, runs
  `decide_remake` and `make_remake`, and only then prints what the remake dropped, each waiting
  command and the new journal. A refused or unreadable `make_remake` prints its message alone. A
  write of the new journal that fails records nothing (`JournalCommandError::Unmade`), and adds
  that a run again decides afresh, and nothing of what it drops, because nothing is gone (plan
  pass CBP-003). A record of the ledger that fails at step 2 may hold the remake or not
  (`JournalCommandError::Uncertain`), and adds that a run again finishes it or decides afresh. A
  move of a journal at step 3 or 4 that fails adds that the next run finishes it. A record in
  place at step 5 that fails (`JournalCommandError::Placed`) adds that the new journal is in place,
  and that a run again or a start records it where the ledger did not: an update of the ledger that
  landed can fail after it, and a run again then finds the zone replaying and is refused (review
  RCBC-001). Each of the last three adds what the remake drops and each waiting command, because
  the run that finishes recorded work says that it finished it and names the new journal alone
  (review RCB-001, RCB-002). The report came first before, so a run whose new journal failed said
  that updates were gone that were not. `config::fail_journal_step_for_tests` makes step 2, 3 or
  5 fail for the tests of the binary, step 5 after its update landed, and
  `config::fail_next_new_journal_for_tests` step 1.
  Where the decision finds a remake that an earlier run left, it says so and makes no other. The
  identifier of its row is new for each run, from the time to the nanosecond, and its origin is
  `Api` with the name of the user, as the other commands of the command line record.
- `tadoru zone journal cut <zone-id> [--at <sequence>]` (`cli::cut_journal`) has the same shape. It
  runs `decide_cut` and `make_cut`, and then prints how many transactions past the point are gone
  and each waiting command, with the same order and the same error text. Its row says
  `zone journal cut {id} at {point}`.
- `ConfigManager::decide_cut` (`command/cut.rs`) decides a cut at a point with the server stopped,
  and writes no transaction. It reads the zone through `prepare_journal_command`. The finish can
  put in place a cut that the start does not stop. Then it answers `CutDecision::Finished` with the
  point of that cut, as the remake does. A zone with no anchor is refused first. Then the reading
  of the start runs. A ledger that fails inside it answers as unreadable, as for the remake.
  - The decision refuses a zone that the start does not stop for its journal, as the remake does.
    ADR-079 has the cut take a damaged journal or one that ends short. So it drops no answered
    transaction of a journal that replays. That refusal does not name the remake, because the
    remake refuses the zone too. Before that refusal, the reading writes what the start writes. It
    cuts a torn append, and moves a header cut short of a journal not in place aside. A reading
    that stops the zone writes nothing to the file. The decision then reads the file again, and a
    file that cannot be read then is unreadable too.
  - It refuses a missing file and a file whose header does not read. It refuses a file of another
    zone, and a file of a journal other than the current one. It refuses a header base or checksum
    that the ledger does not keep for the journal, because the ledger refuses such a cut. It
    refuses a file whose whole frames do not hold the floor with its checksum. The start stops a
    journal that does not hold the point its files start from. Each of these refusals names the
    remake.
  - A row with no zone takes the zone of the header of its file. Where that zone is another, the
    cut is refused, and the file of the zone must be put back. That refusal does not name the
    remake, which refuses the same state.
  - The point is `--at`, or else the last good frame. A good frame is a whole frame before the
    first bad one. A bad frame is past the floor and does not replay onto the zone of the revision,
    which is at the floor. The frames before the first mark that differs replay together
    (`Zone::replay_all`), and a bad frame is one whose transaction that replay refuses. So a run
    that breaks a rule and mends it is good where the whole prefix before that mark folds, as it is
    for a start, and its history is kept only then. A point given with `--at` replays the prefix up
    to it on its own, so a point inside a repair, after the break and before the mend, is
    refused. A frame with the sequence of a mark that counts and another checksum is
    bad too. So is a mark that counts below the header base, which the file does not hold. A
    journal that does not replay is damage, so a cut that kept such a frame would stop again. Where
    no frame is bad, the last good frame is the last whole frame. That is the frame before the
    damage, or the last frame of a journal that ends short.
  - A bad frame at or below the floor is refused and names the remake. So is a point below the
    floor. A point past the last good frame is refused. The refusal names the bad frame, the last
    whole frame, or the base where no frame is whole. It names no remake, because a lower point can
    still take the cut. A point past `i64::MAX`, the highest sequence that the ledger records, is
    refused before the command says anything, and the refusal names `--at` and the remake.
    `Journal::append` writes no frame past that sequence, but the copy of a cut keeps the frames
    as the file holds them, so the ledger would refuse such a cut at each run (plan pass
    CBP-002). The base needs no check of its own: the file holds the floor, and the ledger or the
    record of a revision holds the floor as an `i64`.
  - The cut keeps the header base and checksum of the file, which the floor can be above. The count
    of transactions gone is the highest known pair that counts for the current journal, less the
    point. The pairs are those of the lost rule and the last whole frame. The cut drops the whole
    frames past its point, and the ledger can lack them.
- After its own refusals, and only for new work, a remake and a cut check the set that the next
  start serves after them (`ConfigManager::check_after`). The zone is at its files after a remake.
  After a cut, the kept frames past the floor are replayed onto its files. Each other zone of an
  operator is read as the start reads it, without a write (`ReadFor::Generation`). One that the
  reading stops for its journal counts by its name. The rules of a set run on that set, and then the
  checks across the files. A refusal is `JournalCommandError::Refused`. It names the rule, and asks
  to change the record or the setting that it names first. A zone stopped for its journal takes no
  change until its own remake or cut, so the change goes to the other zone that the rule names. It
  also covers a set that the start would serve with another zone stopped for its replay. A command
  on one zone must not take another down. A read that says nothing of another journal answers as
  unreadable. A retry of a command that an earlier run left finishes before this check, so no crash
  strands a command behind a rule (ADR-079). The files alone are no test, because they can break a
  rule that a journal mends. Review found a remake that dropped such a journal, and the next start
  then refused the whole set. A check of the files stood in for this check for one commit. This
  refusal adds to those that ADR-079 lists for the remake and the cut, and it runs only for new
  work. It assumes a stopped server: it reads without the lock of the applier, with no zone held
  stopped and no `Unsettled` head. The API route that runs the two commands beside a server, a later
  task of ADR-079, must hold `applying` across the decision and the making. It must also read the
  zones held stopped as `replay_for_generation` does.
- `ConfigManager::make_cut` makes the cut that `decide_cut` decided, in the order of ADR-079. The
  decision keeps the `blake3` digest of the octets of `updates.jnl` that it read. `make_cut` reads
  the file again first, and compares the digests. Where the file is missing or differs, it refuses
  and makes nothing, and the cut must be decided again. So the cut copies only frames that the
  decision checked. A file that cannot be read answers as unreadable.
  - Step 1 writes the new journal to `updates.jnl.new` through `Journal::copy_new`. Its header
    keeps the header base of the journal it cuts, and names the point and that journal. The copy
    holds the header to the file it copies: the same zone, base and base checksum, and a cut of
    its id at a point at or past its base. It reads each frame up to the point with `Frames` and
    checks it as `journal::read` does, and keeps none. Then it writes the header and the octets
    of those frames as the file holds them, syncs once, reads the file back and holds it to
    those octets. A header that is not the cut, a frame that stops before the point, and a read
    that differs make nothing, and a file made is taken away again. The writer writes no kept
    frame again, so a frame that an older build wrote past `MAX_FRAME` is kept too, below, at or
    past the floor. The build before wrote each kept frame again through `Journal::append`, and
    the bound of the writer refused such a frame at each run, so only a remake was left (review
    JFFP-008). Each kept frame is checked twice, by the decision and by the copy. The decision
    stops at the first bad frame, and the octets after it stay in `updates.jnl.replaced` alone.
  - Step 2 is `record_journal_command` with `Replacement::Cut`, which writes the journal, its link
    and the audit row in one transaction. Steps 3 to 5 are those of the remake. Both commands
    share them in `put_in_place`.
  - A crash after step 1 leaves a `.new` that no row names. The next run moves it aside and
    decides the cut again. After step 2, 3 or 4, the next run finishes the recorded cut through
    `prepare_journal_command`. It answers `CutDecision::Finished`, and writes no second row.
  - The start finishes nothing. After step 1 the old journal still stops the zone for the reason
    that the decision found. After step 2 a damaged file stops the zone for its damage. Any other
    file stops it, because it holds a journal that the chain replaced. After step 3 the file is
    missing. A point past the floor makes the journal lost, because the point of the cut counts. A
    point at the floor serves the files, and the next update finishes the cut through
    `finish_journal`. After step 4 the start serves the cut. The ledger records it out of place
    until the next writer.
- `ConfigManager::replay_for_generation` replays the journal of each zone of a new generation onto
  its files, and gives the snapshot that the generation serves. In the write path it runs before the
  preflight, which binds what the generation needs, and before the generation is staged. The
  recovery calls it on a generation already staged, before its own preflight, and drops what it
  gives. Both preflights read the set that the generation serves. The plan ran the preflight of the
  write path first, on the zones at their files. It moved after the check when the rules of a set
  moved out of `validate`. It reads each journal through `replay_one` under the
  marks of the new generation, as the next start does. With `ReadFor::Generation` it opens the
  journal for writing, and each directory that the start syncs, as the start does. So a file or a
  directory that the start cannot open fails here too. It writes nothing, syncs nothing, cuts no
  torn append and moves no header aside. So it gives none of the start's failed writes or syncs: the
  cut of a torn append, a move aside, or the sync of a directory. `validate` gives the zones
  unchecked. It spends the budget on the files as they compile, which bounds the memory of the
  compile, and runs the rules of their names (`zones::assemble_unchecked`). Here the stops for a
  journal go into that set, then the replays. Then `UncheckedZones::check` runs the rules of a set
  once, on the set as the next start serves it. So an MX at a host that an update turned from an
  alias into an address passes. `cross_file::check_zones` then runs on that set, whether a zone
  replayed or none. Each zone stopped for its journal counts by its name. A refusal of either
  refuses the generation. A rollback and a restore list each zone that they put back. Each such zone
  stays at its files in that set, and is checked at its files. Where its journal does not read, it
  is stopped there and counts by its name alone. `validate` runs only `cross_file::check_groups`,
  because the files alone refuse a `[[forward]]` at a cut that an update added.
  - A zone stays at its files where the generation lists it or where it has no anchor. A zone
    that this process holds stopped is read too. Where it replays, it joins the set, as the next
    start reads it, and it stays stopped. So a set that breaks a rule with the replay of a zone
    held stopped refuses the generation. That holds though the change does not touch that zone.
    Review found that leaving such a replay out can pass a change that the next start then stops
    another zone for.
  - A reading that says nothing of the journal refuses the generation, whatever it changes. That
    is a ledger that cannot be read, or a journal file or a directory of it that cannot be opened
    or read. The change can be submitted again, and the zone served stays as it was.
  - A zone whose journal the start would stop is published stopped with the reason (ADR-078). So
    no answered update goes from the answers. Where the generation marks the zone and changes its
    records or its apex, the generation is refused instead. `ConfigManager::zone_unchanged`
    compares the records and the apex with the parent's. A `zone.toml` with the digest that the
    parent records keeps the apex, and no file is read. Otherwise the parent's `zone.toml` must
    read and match its manifest. Where it does not, the answer is `UnverifiedParent`. A change
    whose marks follow the parent is refused then, because a zone counted as changed is listed as
    unmarked and loses its journal. `verified_base` checks the running generation first, so only
    a change of the disk during the change reaches that. A rollback and a restore mark nothing from
    the parent, and the recovery computes no marks. Each counts such a zone as changed, which
    refuses only a marked zone whose journal stops. So a rollback off a damaged generation works.
    The recovery asks it against the parent that a staged generation names.
  - After the publish, `settle_generation` sets the head of each replayed zone to the new
    revision. So the next update finds the zone served holding its journal. A head `Unsettled`
    stays. A zone that the check stopped is kept stopped, and its head `At` becomes `Unsettled`.
    The update path names the stop before an unsettled head.
  - Before the check takes a new head for a zone with a head `At` of the journal that the file
    holds, the file must end at the place of that head and hold its history (ADR-172). The history
    covers the header and the checksum of each frame. A head of another journal is left to the
    chain, because the finish of a replacement of ADR-079 changes the journal under it. Otherwise
    the reading answers `Stop::Differs` with "the journal differs from what this process wrote",
    and the first reading that finds it stops the zone in this process: a generation, one that is
    refused because it changes the zone included, a checkpoint, a freeze and a thaw. The cause
    stays beside the stop (`ConfigManager::differing`), so each later generation that changes and
    marks the zone is refused with the reason of the stop. Each refusal says that this process
    stops the zone until a start of the server reads the journal again, never what the next start
    does, because a start has no head. A published deletion of the zone takes the stop, its cause
    and its head with it. Each writer of this process moves the head to what it appended, so only
    a change from outside the server meets it. Review found a frame written again with a valid
    checksum after a prune, and a generation that served it under a new head (JFG-002), then the
    false words of a refusal and a later generation that took the marks of the file (RJG-002,
    RJGA-002, RJGA-003).
  - A restore submits `Payload::Adopt`, which puts back other files. Its generation lists each
    zone that the parent marked or listed, and each zone whose journal under the parent is lost.
    Such a zone serves its files, or is stopped where the start would stop it. For any other zone
    that the parent holds, a journal with nothing past its header base is marked at that base,
    where nothing knows a transaction past it. It replays nothing. A missing journal, and a header
    cut short, record nothing. Any other journal lists the zone, and so does a journal of a zone
    that the parent does not hold.
  - A test switch, `FILES_ALONE`, checks one generation against its files alone, as an earlier
    build did. It runs `cross_file::check_zones` on the files and replays nothing. Tests that need
    the state that such a build left use it. So do the tests of the marks over a ledger that
    cannot answer.
- `replay_one` gives a `Stop`: `Journal` for a journal that is lost, does not read, does not hold
  its marks or does not replay, and `Failed` where a read of the ledger, or a write of the reading
  such as the cut of a torn append or a move aside, failed, so nothing says whether the journal is
  whole. Both carry the reason that the start gives, and the start stops the zone for either.
  `knows_past` and `waiting_names` keep their answer on a failure, yes, and `try_knows_past` and
  `try_waiting_names` give the error, which the reading turns into `Failed` and logs. Where the
  chain of the zone cannot be read, every later stop is `Failed`, because the rules without an
  anchor read a cut or a remake as a journal that does not hold its marks. A lost reading is
  `Failed` where a waiting command alone made it lost and the ledger could not say, and where a
  missing journal is lost because the ledger cannot be read (ADR-080). That narrows ADR-079 for
  the remake: such a zone takes a remake once the ledger reads, which the remake needs anyway to
  record its journal. A file that cannot be opened for its appends is `Failed` too, because it says
  nothing of the journal. `decide_remake` answers `Failed` as `JournalCommandError::Unreadable`,
  so a failed read decides no remake that drops a journal that replays. Each kind has a test, a
  failed cut or move aside excepted. The two journal commands read the zone through
  `prepare_journal_command`, which holds the finish, the answer that the work is done and the
  refusals that both share.
- A row before migration 5 takes the zone of the journal that replaces it. The writer reads the zone
  of such a journal from the header of its file first, and refuses a link where that zone differs,
  because only the writer can read the file. A journal that the ledger never recorded gets no row.
  It cannot be recorded later, because it comes before the journal that replaces it.
  `replacement` and `successor` read a link from either end. A random walk of writes holds the
  rules after every step, and that each refusal is a refusal of the ledger that wrote nothing. The
  walk found the rule on a journal with no row.
- `config::journal::chain::chain` reads no file and no database. It takes the `Standing` of the
  zone in the running revision (marked with its base mark, listed, or neither), the journals of the
  ledger in the order of recording (`Recorded`), and the header of the file. It gives the anchor,
  the journals of the chain from the journal of the anchor to the current one, and the floor, or
  `None` where the zone has no anchor. The floor of a remake is its header base as the ledger keeps
  it. The prune never moves the floor of a kept revision (ADR-151).
- A header link counts only where the ledger records no link out of the journal it names and no
  link into the journal of the file, and where it closes no circle with the links of the ledger. A
  file, a link or a journal of another zone is no part of the zone, and the walk visits each journal
  once. Review found a header link that gave a journal a second link in, so the walk and the count
  disagreed.
- `Chain::counts` says whether a pair counts for the current journal. It walks back through cuts
  alone, at or below each cut point, inside the chain or behind the journal of the anchor.
  `Chain::holds` adds that the journal has the sequence and checksum of the mark, as its header
  base or as a frame.
- A property test runs `chain` over 3,000 random histories of cuts and remakes. The zone is marked
  on one of the journals, listed, or neither. Around each history come journals of another zone, a
  last link that only the header holds, and a header that names the current journal where the
  ledger records a link out of it into another zone. A model that reads the history alone gives the
  anchor, the chain, the floor and the pairs that count, and `None` for a listed zone with no
  remake. Review found the first version holding no anchor.
- `ControlStore::journals_of` reads what the chain of a zone needs, in the order of recording: each
  journal of the zone, each journal that names no zone, each journal that the header of the file
  names (`chain::named_by`), and each journal of another zone that a link joins to one of those.
  Each comes with its first revision and the journal it replaces. `chain::recorded` turns the rows
  into the `Recorded` of the chain function. The rows of another
  zone are there for the rules that read them: a link of the ledger out of a journal keeps a header
  link out, wherever it goes, and the walk stops at a journal of another zone. Review found the
  first version missing a journal of another zone that only the header names.
- `config::journal::lost::lost` reads no file and no database either. It takes the chain, the file
  as it reads (`FileReading`: missing, header cut short, or holding a journal of the zone with its
  end), the pairs that the reader knows, and `Known`: whether the ledger records the current
  journal in place and whether a waiting command names the zone or names none. It gives the reason
  the current journal is lost, or `None`. It adds the point of the cut that made the current
  journal as a pair (`Chain::cut_point`). The floor is no pair, as ADR-079 lists the pairs: a remake
  holds its own header base, and the base mark comes with the marks. A pair that does not count is
  no reason for a stop. A missing file and a header cut short end at the floor. A file that does not read for
  another reason is stopped by its caller before it asks. A header cut short of a journal in place
  does not read even where it is not lost. `lost_without_ledger` reads a missing file as lost where
  the ledger cannot be read. Review found the cut point held by no test of its own.
- The start reads the lost journal (`replay_one`). A file behind a link to nothing does not read,
  and it is checked first. Where the zone has an anchor, the start builds its chain from
  `journals_of` and the header of the file, and asks `lost` with the highest sequence of each
  journal, the marks of the running revision, a head of this process, and whether a command left
  at `received` names the zone. A lost journal stops the zone, and nothing is written for it. A
  damaged file, or a file of another zone, is no reading for `lost`, and it stops the zone for its
  own reason. A header cut short of a current journal that the ledger records in place stops the
  zone. Not in place, it moves to `updates.jnl.torn`, whatever the marks. A mark whose pair does
  not count is no reason for a stop. The file must hold the current journal and its floor, and the
  replay starts at the floor. Where the ledger cannot be read, a missing file stops only a zone that
  the revision marks or lists, that a head names, or whose directory is there (ADR-080). Any other
  such zone serves its files and takes no update. A header cut short stays where it is and stops
  the zone. A zone with no anchor keeps the rules of ADR-078. A missing journal of a zone with an
  anchor that is not lost, marked or not, leaves the zone at its files, and the next update makes
  the journal again (`remake_missing`).
- `bound` reads the lost journal the same way, without the rule of a waiting command, because its
  own update waits. A lost journal refuses the update. With an anchor, a mark whose pair does not
  count is no reason for a refusal, and the zone served holds its journal where this process
  published it after its last append, or where the current journal holds no transaction past its
  floor. So a remade or cut journal takes updates. A missing current journal that the ledger records
  in place, or of a zone that the revision marks or lists, is made again before the row of the
  update (`remake_missing`). `bound` refuses it only where the check of the remake refused or the
  remake failed. The start names its zone at its files, and the refusal or the failure names it
  with its own reason. A journal never in place took no append,
  so the next update of a zone that is neither marked nor listed makes a first journal over it. A
  journal whose file is there and whose row is not in place, of a zone with an anchor, is recorded
  in place just before the append, once every check passed. The health report names a listed zone
  that has an anchor only where the start stopped it or left it at its files, because such a zone
  takes updates. Review found the start, `bound` and the next start reading a moved header three
  ways.
- A property test runs `lost` over 3,000 random lines of cuts and remakes, marked on one of the
  journals or neither, with a file that is missing, cut short, the current journal at a random end,
  an older journal, or a journal of no line, and random pairs and `Known`. A model that reads the
  line alone gives the reason or none.
- `config::journal::Journal` owns the file for the command applier. `create` takes
  `STATE_ROOT/zones` and a header whose random id the caller made (`journal::new_id`). It makes each
  missing directory, gives it and the one it finds mode 0750 whatever the umask, refuses a file or a
  link in their place, and syncs the one above each. It writes the header in a file of mode 0640,
  and syncs the file, the directory of the zone and `zones` before it returns. An existing journal
  is an error. The applier, the cut and the remake write a new journal to `updates.jnl.new` and
  move it into place (ADR-079). The applier and the remake write it with `Journal::write_new`,
  which writes no frame. The cut writes it with `Journal::copy_new`, which copies its frames as
  the file holds them, so no caller writes the frames of a file again (plan pass CBP-004). A
  create that fails removes its file where it can. `open`
  syncs the two directories and the state root, reads the file, refuses a journal of another zone,
  and stands after the last whole transaction with what follows it: no tail, a short frame, a
  damaged one, or an append that failed. `cut` cuts a short frame alone, because the design never
  cuts damage. `append` takes the transaction after the last one where nothing follows it, writes
  it, and calls `sync_data` before it returns, which writes the length of the file with its data. A
  write or sync that fails leaves what the disk holds unknown, so the journal cuts the file back and
  syncs it as far as the disk lets it, and takes no append until it is opened again. `append`
  refuses a sequence past `i64::MAX`, which the ledger cannot record. The command applier calls it
  in the task of `Payload::ZoneUpdate`.

A start reads the journal of each zone after the base of the current generation. The framing
decides what a bad transaction is:

- **A torn append.** The last frame is short: its length or its length check is incomplete, or its
  length passes its check and asks for more octets than the file holds. No outcome row of the ledger
  for this journal id records a sequence number past the last whole frame. No generation names such
  a number either, and the highest sequence of the journal in the ledger (`journal_highest`) is not
  past it. That witness also holds the place of an update whose outcome row the ledger did not take,
  so a short frame at or below it is lost, not torn. Rows of an earlier journal of the zone do not
  count. A short header can lack the command id, so the start reads the sequence numbers of the
  ledger rather than the id. The append never finished, so the change was never synced or answered.
  The start cuts the file before it and logs a warning. It cuts a torn append only after the whole
  frames before it replayed, so it cuts no journal of a zone that it leaves at its files or stops
  before the replay (ADR-078). The journal of a listed zone is read, not opened.
- **A transaction that the start writes again.** A short last frame where the active generation
  names a transaction that the start appends: a rollback, a thaw or a base (the sections below). The
  generation is the commit of that change, and `pending.jnl` holds its bytes. The start cuts the
  short frame, appends the bytes of `pending.jnl`, syncs them, and then serves. It never computes
  the transaction again.
- **Damage.** Every other bad frame: a length that fails its check, a whole transaction that fails
  its checksum at the end or in the middle, or a short frame where the ledger or a generation
  records a sequence of this journal id past the last whole frame, other than a transaction that the
  start writes again. A whole transaction was written and synced, and the server can answer it
  before step 4 records the outcome. The start never cuts it. The zone answers SERVFAIL, the health
  report names it, and the rest of the server starts. The zone keeps its place in the configuration
  as its file alone, so a generation that changes something else is still checked and made.

A damaged journal has a way back. `tadoru zone journal cut <zone-id> [--at <sequence>]` runs with
the server stopped. It keeps the frames up to the point, each with its sequence number and
checksum, and writes them into a journal with a new id. The point is `--at`, or else the last good
frame of the file. That is the last whole frame before the first frame that does not replay, or
that differs from a mark that counts. The frames before that mark replay together, so a run that
breaks a rule and mends it is good where that whole prefix folds. A point given with `--at` inside
the repair is refused. Where no frame is bad, it is the frame before the damage, or
the last frame of a journal that ends short with no damage. Its header also records the point and
the id of the journal it came from, and the ledger records the same link (ADR-079). It takes the
order of the remake (ADR-079), and a second run finishes a link that the ledger records. The
transactions after the point are gone, and the command says how many. It refuses a point below the
floor, which the files already hold, a missing file, and a zone with no anchor. It also refuses a
file whose header does not read, and a file that holds a journal other than the current one. It
refuses a header base and checksum that the ledger does not keep, and a bad frame at or below the
floor. It names the remake for each. It refuses a point past the last good frame. It refuses while
`pending.jnl` exists. `manual/cli.md` lists the command,
and `manual/troubleshooting.md` names it beside the health line of a damaged zone.

A generation can name a head past the cut, because a change of `server.toml` after the damaged
transaction recorded it. The start reads such a mark against a cut journal as a cut, not as a lost
journal: it replays the kept frames from the floor, by sequence and checksum, and logs the cut
once. The next generation records marks from the new journal.

A bit flip in the length of a synced transaction fails the length check, so it reads as damage and
not as a torn append. A checksum alone never decides that a change can go.

The command ledger in `control.sqlite` and the journal are two stores, so the order of the writes
decides the recovery:

1. The command row is written at `received`, as for every command.
2. The transaction, with the id of the command, is appended and synced. This is the commit.
3. The zone is published to the query path.
4. The outcome row is written: the code, and the sequence number of the transaction. Where the
   ledger does not take it, the applier tries once more. Where that fails too, it writes the place
   alone as the highest sequence of the journal (`ControlStore::record_highest`). Where that fails
   as well, the update answers SERVFAIL, with no witness of the transaction in the ledger.

A start reads the journal before it serves. Where the scans of the zones that a command at
`received` names are complete, the command gets the outcome `activated` where its id is in a journal
of those zones, with its places. A command whose id is in none of them is discarded, which is the
recovery of `04-command-write-path.md`. A command that names no zone waits for every zone. The scan
of a zone is incomplete where its journal does not read or is lost (ADR-079). For a zone with no
anchor, it is also incomplete where a pair that counts for its journal is past its end, or where the
zone is listed and its last recorded journal is in place, has no link out, and is missing. A reason
that names no zone, such as a directory of the zones that cannot be read whole or marks that are not
known, makes every scan incomplete. A command of a zone whose scan is incomplete stays at `received`
until a start whose scan of that zone is complete. The client of an interrupted update lost its
response either
way. A retry through the API carries the same `Idempotency-Key`, and it gets the recorded outcome.

The ledger, not the journal, is where a retry is matched. The journal holds the id for the recovery
alone. A row of origin `DynamicUpdate` or `Acme` stays in the ledger while the journal holds its
transaction. A resubmission of one command within that time gets its outcome. A DNS client that
sends an update again gets a new identifier, so the zone decides it again. The ledger also keeps the
highest sequence of each journal id, which the rules of a torn append and of a lost journal read.
Older rows of those two origins go, so the DHCP renewals of a year do not fill `control.sqlite`.
Rows of the other origins are the history of the configuration, and they stay. The prune of the
journal never drops a transaction whose command is still at `received`, and the recovery runs before
the first prune.

### Marks, checkpoints and rollbacks (ADR-070)

Each generation records two marks per zone, as `JournalMark` values of the journal id, the sequence
and the checksum:

- The base: the transaction that its `records.zone` already holds.
- The head: the last transaction at the moment the generation was made.

The zone at the head of a generation starts from the `records.zone` of that same generation and its
base. The transactions after that base are replayed up to the head. After a rollback of a static zone, another
generation with the same base can hold another file. So a generation is never rebuilt from the file
of another one.

Every check of a new generation reads the zones that way: the file, with the journal replayed from
the base to its end, which is the head that the new generation records. Between two checkpoints the
file is not the live zone. A check against the file alone lets through a `[[forward]]` at a cut that
an update already removed. It also refuses one at a cut that an update added. The command applier
replays the journal for the check of a generation, and writes nothing. The recovery finishes a
generation left staged with the same check, under the marks that the generation records. It reads a
change of a zone against the parent that the generation names, with the test of the write path
(`zone_unchanged`). So a change of a zone whose journal the reading stops is refused there too. A
command whose revision already runs is finished without the check, because the pointer moved. A
rollback lists each zone that its parent marked, and checks it at its files. So a rollback to a
generation whose forward needs a cut that only a journal holds is refused. The rollback task lifts
that. `tadoru config validate` of a zone checks its files alone and reads no journal. Review found
that a read from another process cannot answer what a generation answers beside a running server:
the server holds heads in memory that no file has, the ledger can change under the read, and a
read-only open of SQLite can still leave a side file owned by the caller. So the change itself is
the check with the journals, and a change that it refuses writes nothing. The check of a restore
reads no journal while the archive carries none. The generation of the restore lists each zone that
the parent marked or listed, and each zone whose journal under the parent is lost. It serves such a
zone from its files, or stops it where the start would. For any other zone that the parent holds, a
journal with nothing past its header base is marked at that base, where nothing knows a transaction
past it, and replays nothing. A missing journal, and a header cut short, record nothing. Any other
journal lists the zone. The backup task that copies the journals replays them there.

A checkpoint makes a generation whose `records.zone` is the zone at the head. It uses
`Document::apply` of `04-zone-files.md`, so the file keeps its comments. It runs where more than
1,000 transactions, or more than 4 MiB, sit after the base, or where the work of their replay passes
4,000,000 records (ADR-081). A zone without an update policy is also checkpointed once it is quiet:
five minutes after the last change transaction after its base, whatever made it. A freeze, a thaw
and a base transaction change no record and start no timer, and a frozen zone is never checkpointed
by this rule. The freeze task of `06-freeze-thaw.md` adds that check. An API change, the removal of
an ACME challenge record, a rollback transaction, and an update policy removed while transactions
wait all lead there. A start schedules the checkpoint of every such zone, so a restart inside the
five minutes does not forget it. The start reads the time of the last change once against the clock,
and holds the gap to between 0 and five minutes, so a clock that jumped moves the checkpoint by five
minutes at most. So a script of twenty API changes makes one checkpoint, not twenty, and a
certificate does not make the next hand edit need a freeze. A hand edit in those five minutes is
refused. The message says that the changes reach the file within five minutes, or at once with
`tadoru zone freeze`. The task of `06-freeze-thaw.md` that refuses a hand edit of a dynamic zone
owns that refusal. Each checkpoint is a generation, so it counts against the ten generations that
the store keeps. At this rate a busy DHCP network with a small zone makes a few checkpoints a week.
A large zone makes more. A zone of 100,000 records with 200 transactions a day is due every 41 of
them, so it makes about five checkpoints a day, and the ten kept generations then reach back about
two days.

The command is `Payload::Checkpoint` (`crates/config/src/command/checkpoint.rs`), of origin
`DynamicUpdate` with the zone, so the audit keeps every row of that origin that has a revision. It
runs under the lock of the applier. It first finishes a replacement of the journal that a writer
left (ADR-079), then refuses a stopped or unsettled zone, a journal that does not read whole, and a
zone with nothing past its base, all before it writes a row. Where the running revision already
marks the zone with base and head at the journal's head, the checkpoint is done and writes nothing.
Each attempt has an id of its own, so a failure, or a rollback that lists the zone again, never
stops a later attempt at the same head. `zones::checkpoint_text` writes the change through
`Document::apply`, and keeps the text only where it reads back as the zone at the head, fits one
master file, and fits what the other zones leave of the whole configuration, as the room below
counts it. Otherwise it writes the export under the same check and
logs once that the layout of the file was not kept. A
listed zone whose journal is whole is bound to its files, as the maintainer decided. After the
publish, the zone's head moves to the new revision. Review found a failed attempt that stopped every
later one, and a rollback that left no way back.

Every writer of a zone leaves room for its checkpoint (ADR-094). `zone::Zone::text_bound` is an
upper bound of the export of a zone that adds up record by record, and each change carries it
(`zone::Change::text_bound_after`). Take a zone with a transaction past its base that the snapshot
serves whole. Its room past its file is its bound less its `records.zone`. Some zones can lack part
of their journal in the zone served. Such a zone is held stopped or at its files, or the running
revision lists it as unmarked. Or its head did not settle, or the snapshot does not serve it. Each
such zone takes one whole master file less its file instead. The room of the set is every file of the running
revision, plus the room past its file of each zone. `apply_update` passes a change where the zone
after fits 16 MiB by its bound and the set after fits 256 MiB (`command/room.rs`). Otherwise it passes
only a change whose zone after writes a shorter export that fits 16 MiB and the set. So a zone past
a cap by its bound can shrink. A zone past a cap by its export needs a freeze, an edit and a thaw. The check
runs after the zone after is built and before the checks across files. A client update, the record of
an ACME challenge and the record change of the API all meet it. Past one file, a client update gets
REFUSED and the ACME record is refused for good. Past the set, the zones with updates are noted due,
a client update gets REFUSED, and the ACME record is tried again. The zones are noted due for room
(`Why::Room`). The tick checkpoints such a zone whatever its limits say, because its checkpoint gives
back the room past its file. It still gives way to waiting updates, as any due zone does. Review
found the tick dropping a zone with a policy that was below its limits, so the set stayed full for
good. A bound less than the records that a change removes refuses the change, and the next update
counts it again. The bound is kept under three
things: the place of the head, the digest of the journal up to it, and the digests of the files of
the zone. A revision that changes neither keeps
it, and a checkpoint keeps it under the file it writes. A checkpoint writes a text that fits one file
and what the other zones leave of the set, so every checkpoint fits.

A generation counts the room of the set too, as ADR-094 asks of a task of
`10-dynamic-updates-later.md`, by the rules of ADR-096. `stage_and_flip` counts it after `replay_for_generation` and before
anything is staged (`check_generation_room` in `command/room.rs`). The count takes every file of the
new set. It adds the room past its file of each zone that the new marks record with a transaction
past its base. A zone that the snapshot of the generation serves whole counts its bound. Some zones count
one whole master file instead. The snapshot serves such a zone stopped, or the marks list it as
unmarked. Or this process holds it stopped or at its files, or its head did not settle. A
zone that the generation deletes counts nothing. The bound comes from the cache of the writers. Where
the generation leaves a zone as it was, the digests of its files come from the running revision. So a generation that changes no zone counts no bound again.

An edit of the operator and a thaw are refused where the count passes the whole configuration. The
count must also be larger than the count of the running revision. A generation that does not raise
the count passes, even past the cap, so an operator can always make the configuration smaller. The
count of the running revision comes from the live snapshot where it serves that revision. Without
one, as in the command line and at the reconcile of a start, it comes from a lower bound: the files
of the running revision, and the count of each zone that the generation leaves as it was.

A refusal notes the zones with updates due for room, and names them. It also names each zone that
counts a whole file, and promises no checkpoint for it: such a zone gives its room back once its
journal binds to its files again. A checkpoint by hand, `tadoru zone checkpoint`, binds a listed
zone whose journal is whole. A cut binds a zone that the server stops for a damaged journal, where
the ledger anchors the journal. A remake binds a zone that the server stops for its journal or that
serves its files. A zone whose head did not settle binds at the next start. The
plan named a freeze and a thaw here at first, but a freeze refuses each of these zones. A frozen zone is not noted
due, because the tick never checkpoints it, and the refusal says that its room waits for its thaw.

A rollback and an adoption, which a restore and a start submit, warn instead and activate, and so
does the recovery of a staged revision. They warn whenever the count passes the whole, also where
they lower it. They are the ways out of a bad revision, so they pass this
check as they pass the refusals that read the clock. A revision that a build before this check
staged is counted at its recovery. Each update that grows a zone is then refused by the room of the
writers until there is room again. A checkpoint is not counted. It never leaves the count past the
whole configuration: it keeps a text only where it fits what the others leave, and otherwise writes
the export, which its bound holds.

The zone at the head is the zone that this process serves, where its head proves it: `Head::At` at
the last whole transaction of the journal, with the digest of that journal, under the running
revision, which is also the revision of the live snapshot. While that revision is live, the zone
served holds the journal up to that place. Any other head, or none, replays the journal from the
files, as before. Where a head `At` of that journal ends at the same place with another digest, the
check of the generation of the checkpoint then stops it, so no file takes octets that this process
did not write (ADR-172). A journal with no transaction, or one whose base is its head already, goes
to the replay too, which says why it takes no checkpoint. The checkpoint builds its files once,
under the lock of the applier, and the staging of its command takes that build. Benchmarks found
that the checkpoint grew by about 1.6 s per transaction, with a replay one by one. With the fold, a
checkpoint of a journal of 100 takes about 7.9 s, and one after one update about 6.8 s
(`benchmarks.md`).

Three triggers make a zone due: more than 1,000 transactions past its base, more than 4 MiB of them,
or a work of their replay past `CHECKPOINT_REPLAY`, 4,000,000 (ADR-081). The octets of a frame are
those the file holds, its length and check included. So a frame past `MAX_FRAME` past the base
counts in full, and its zone is due. Only an older build, or a journal made by hand, holds such a
frame. The work is the size of the zone after each transaction past the base, summed. A replay that folds builds the zone once, so the
third trigger keeps two reasons (ADR-097). It bounds a replay that the fold refuses, which then
replays one by one at about 7 µs a record, to about 28 s per zone. It also bounds how often a large
zone checkpoints, and so the rate of generations. The work of a replay counts the records turned off with the rest.
A record turned off or on counts 0, one added off adds one, and one deleted while off takes one
away. The work only grows, so a zone that shrinks does not fall back
below the limit, and the tick that reads it again keeps it due. Against the strict limit, a zone of
100,000 records that keeps its size is due at its 41st transaction, one of 10,000 at its 401st, and
one of 4,000 records or fewer at its 1,001st, by the limit of transactions. The bound is per zone,
and it is soft. A due zone gives way to updates, but no longer once its work passes twice the limit.
A start or a generation replays each zone whose journal folds at about the cost of building it
once, plus its changed records: about 0.6 s for a zone of 100,000 records with 1 to 100 transactions
of one record each (`benchmarks.md`). A zone whose journal the fold refuses costs up to about 28 s
more. The applier counts the transactions at each update, from the reading that `bound` already
makes, with the size of the zone carried from the update before, so no update counts the records of
the zone one by one. A start counts them for every zone that it serves and does not stop, from the
size of the zone served. A listed zone with no anchor takes no update and no trigger, so its
checkpoint is made by hand: a person runs `tadoru zone checkpoint <zone-id>`. While the server runs,
the command sends `POST /api/zones/{id}/checkpoint` over the socket (ADR-098), with a key of its
run. The route is `crates/api/src/zone_checkpoint.rs`. The server runs
`ConfigManager::checkpoint_named`, or `checkpoint_keyed` for a request with a key, at once, under
the lock of the applier. A repeat of the key answers what the ledger holds for its first try, so a
retry after `still-writing` makes no second checkpoint. A frozen zone is a `409 zone-frozen`, and a
stopped zone or an unsettled head a `409 zone-state`. It
does not give way to the updates that wait, as the tick does. With the server stopped, the command
runs `ConfigManager::checkpoint_with_server_stopped`. The audit records the person, with the
origin `api`. Under the lock of the applier, and before any write, the command refuses four
states that a start settles first:
- an unfinished command of a revision or of the zone, which the checkpoint overtakes
- a running revision whose files do not match its record
- a config root that holds an edit that the running revision lacks, which the projection writes
  over
- an `updates.jnl.new` of the zone, which the start finishes or moves aside

It also runs the preflight of this machine on the running revision before the row of its command.
The applier runs it on the generation only after that row. The short check of the fixes found the
refusal after a write.

The command then serves the running revision into a live pointer of its own, with nothing written
(`ConfigManager::serve_without_writes`). It serves it as the next start does. It keeps the zones
that the start stops, the zones at their files, the freezes and the checks across the files. The
start repairs some journals first, such as a torn append that it cuts. Such a zone counts at its
files, because that write can fail and stop the zone. So the checkpoint never counts more room than
the start does, and keeps the layout of the file where it fits. Where the serve fails, the
checkpoint writes the export, and the command says so. Where the new file is the export, the command
says that too. The review of
the first build found the serve dropping the zones at their files, and the command overtaking a
staged command.

A listed zone with the anchor of a remake under its revision takes updates, and keeps its trigger.

A timer of the binary wakes once a minute and runs at most one due checkpoint, on a blocking thread
of its own. The zone due longest goes first. The timer gives way while an update holds a place in
the queue of the query path. An update holds it from before it is sent until it is answered or
dropped. It gives way
until a zone has waited ten minutes (`CHECKPOINT_WAIT_SECONDS`). A tick holds the lock of the
applier from its claim of a zone to what it keeps of the outcome. No update or generation comes
between them. Just before the checkpoint, the tick reads the zone again. A listed zone with no
anchor, and a zone no longer past a limit and not quiet, lose their entries and take no checkpoint.
A panic of the checkpoint puts the zone back as due.

A stop of the server stops the timer and waits for the checkpoint that runs. It then stops the
watcher, which finishes its pass, and closes the command applier (`ConfigManager::close`). The
close waits for the writer that holds the lock of the applier: an API change, an update, or a pass
of the watcher. Every later writer is refused with `CommandError::Stopping` before it reads or
writes anything, so no row, no file and no publish come after it, and no revision lands after
`snapshots::settle`. Each of the three waits warns once after 30 seconds, and waits on. An update
that comes during a stop answers SERVFAIL, and an API change answers 503 with the problem type
`stopping`. Review found writers that `shutdown_timeout` left running on its blocking threads.

A quiet zone is a due entry of a second kind, whose moment is five minutes after its last change
transaction past its base (`CHECKPOINT_QUIET_SECONDS`), and can lie ahead. A tick runs no zone
before its moment. After a generation, the applier notes each zone whose update policy that
generation took away: the snapshot before held it with a policy, and the new one holds it with
none, of origin `Operator` and not stopped. It reads the record of the revision once, and the wall
clock and the monotonic clock together, under its lock. The start notes every zone without a policy
that it serves and does not stop. A zone with a policy takes the two triggers alone.
`ConfigManager::note_quiet` notes a change of a zone without a policy. An entry at the same place
stays as it is, so its moment and the bound of its wait do not move. Where the place moved, the
later moment wins, and a zone due past a limit stays due as it is. The API changes of
`07-zone-types.md`, the ACME removals of `09-acme-dns01.md`, the rollback transactions and the thaw
of `06-freeze-thaw.md` call it when they land.

A scan passes over a zone only where its journal is cleanly not there: its read and its metadata
both say so. Any other journal that does not read notes its zone due now, so the tick reads it again
under the lock. A checkpoint that still cannot read it fails into the rules of a retry, and the
failure keeps the place that the journal holds under the lock, where it reads. Just before the
checkpoint, the tick reads the zone again, with the policy of the zone served then. A zone that a
policy covers again, and that is past no limit, loses its entry. A quiet entry at the place where it
was noted keeps its moment, so a wall clock that stepped back does not move it again. Any other
entry of a quiet zone takes its moment from its last change, by the clocks of the tick. Where that
moment lies ahead, the entry goes back with it, and nothing runs. After an entry is dropped or put
back, the tick goes on to the next zone in the same lock. A checkpoint, by hand or by the tick,
drops the due and failed entries of its zone at or below its head. A quiet zone gives way to updates
and fails as a zone past a limit does. Review found a stale entry that ran a quiet zone at once, a
reading that failed and was dropped, every journal without a policy read at each generation, a ripe
moment moved by an unrelated generation, and a moment moved again by a wall clock that stepped back.

A failed checkpoint keeps the place of the journal that was noted, and the revision that the tick
read before any check. It is warned once for that place. Its zone is due again once its journal
grows by 100 transactions, after an hour, or under another running revision. In a large zone it
grows by fewer: the limit of the replay over the records of the zone, and at least one. Another
journal counts as grown. The timer notices the hour and the revision, so a quiet zone is tried again
too. The wait and the hour read a monotonic clock. The failed state lives in memory, so a restart
tries a failed zone once more, which the number of restarts bounds.

An update that comes while a checkpoint runs waits for the lock of the applier. Its deadline is the
deadline of its query, about 3.5 seconds by default. Where the checkpoint takes longer, the update
answers SERVFAIL. A client can send it again safely, with a prerequisite or after it asks the zone. The benchmark task measures how long a checkpoint takes, through `ConfigManager::checkpoint`.
Review found checkpoints that ran ahead of queued updates, and a busy queue that kept them from
running. It also found a failed zone that was never tried again, and a zone listed since it was
noted.

A rollback to generation G restores the configuration files of G, as `03-generations.md` says, with
one exception: the zone files. For each zone, the new generation commits this:

| The zone is in                     | `records.zone` and base of the new generation | Journal                                   |
| ---------------------------------- | --------------------------------------------- | ----------------------------------------- |
| Both, static in each: no update policy, no change transaction between G's base and G's head, and none after the current base | Those of G, as for any file, with the current head as base | Nothing appended |
| Both, with the same apex, and no `$INCLUDE` in the current zone | The current ones, unchanged | One transaction from the head to G's head |
| Both, with the same apex, and `$INCLUDE` in the current zone | The zone at G's head, written out | One base transaction |
| Both, and the difference holds an ANAME | The zone at G's head, written out         | One base transaction                      |
| Both, with another apex in G       | The zone at G's head, written out             | One base transaction                      |
| G alone                            | The zone at G's head, written out             | One base transaction                      |
| The current generation alone       | None: the zone is deleted                     | Kept, as long as a kept generation holds the zone |

A base transaction changes no record. It says that the `records.zone` of the generation holds the
zone at this point of the journal. Its sequence number is the base of that generation. Replay
starts after it. Without it, a restored zone replays the changes that the journal holds after G's
head. Those changes came before the delete or the rename, and the zone is then not G.

The fourth row exists because ANAME has no wire form, so no transaction can carry its change. The
fifth row exists because a zone id survives a change of its apex. The current records then sit
outside the apex of G, and no difference of records turns one into the other.

A row that writes the zone out takes G's own files instead where G's zone was static. Static here
means no change transaction between G's base and G's head. Those files are the zone, and they keep
its comments, its order and its `$INCLUDE` files. The base transaction is appended as in the row.
The restore writes the new serial into G's file through rule 4 of `Document::apply`
(`04-zone-files.md`). An SOA in an included file takes the canonical fallback, with its warning. The
rollback that is built takes this fallback for every zone whose serial moves: where an `$INCLUDE`
line splits `records.zone`, the file is the export of the zone with the serial moved, and a warning
says that the layout was not kept. An export past the bound of one master file or of the whole
configuration is not written, and the serial stays, with a warning. The included files stay, and
nothing reads them.

A rollback by the other rows restores every record of G but the serial. The serial of the new zone
moves forward from the last serial that the zone served, by the scheme of the zone
(`08-zone-defaults.md`). For a zone that exists now, that is its current serial. What is built takes
the current serial as the one ahead of the others, of those that a secondary can hold: the serial of
the zone in the live snapshot, a stopped zone with the SOA of its files, the serial of the files of
the running revision, read zone by zone against its record, and the serial after the last whole
transaction of the journal that the running record marks and does not list as unmarked
(`08-zone-defaults.md`). This is case A. A deleted zone, a zone whose apex changed under its id, a
journal that a cut or a remake replaced, and a restore are case B, parked until phase 12, where zone
transfers are designed. A hand edit of a static zone writes no transaction, so the journal is not
the source. For a deleted zone, the generation that deletes it records its last serial in its
manifest. Each later generation carries that record forward while a kept generation holds the zone.
G's own serial is older, and a secondary that already holds the current serial never transfers a
zone with an older one. The same holds for the rows that write the zone out.

The first row keeps a static zone static. A zone that was static in G and is static now rolls back
like any other file. The new generation takes the current head as its base, so replay reads nothing,
and no change made after G comes back. Its serial moves forward as the paragraph above says, in the
SOA line of G's file alone, where G's serial is behind a serial that the zone serves now. G's serial
stays where it is ahead of each, and where it is the served serial with the same records. A zone
that does not meet all three conditions takes one of the other rows. A zone that an operator edits
by hand with `$INCLUDE` is the common case. A transaction there makes it dynamic, and a dynamic zone
refuses `$INCLUDE` (`04-zone-files.md`).

The second row is the reason for the exception. The transaction turns the zone at the head into the
zone at the head of G, and it applies on top of the current file. G's file with that transaction on
top is a zone that never existed.

The generation is the commit of the rollback, the way it is the commit of a thaw
(`06-freeze-thaw.md`). The query path sees the rollback once: the snapshot is published after the
transaction is synced, under the lock of the command applier. A query never meets the files of G
with the records of the current zone. Its manifest names the rollback and the command. The transaction is appended
after the generation is active. A start that finds an active generation naming a transaction that the journal lacks appends it
before the zone serves. This holds for a rollback, a thaw and a base, whether a short frame of it
exists or none does. A base of a zone created again over a kept journal is such a transaction. So a
crash before its append does not read as a lost journal.

The start must write the same bytes that the mark names, and the clock moved since. So the command
applier writes the encoded transaction first, to `STATE_ROOT/zones/<zone-id>/pending.jnl` beside the
journal, and syncs it before it activates the generation. The manifest of the generation names the
command id and the checksum of those bytes, and the mark holds the same checksum. The file is not
part of the generation: `project`, `verify`, a rollback copy and the replication of phase 14 never
see it. The start appends that copy and deletes the file, and never computes the transaction again.
The `Time` field and a serial of the `unixtime` or `date` scheme then stay what they were at the
commit. The recovery needs nothing of G.

A start runs the recovery of every zone before its first prune of the journal. So a pending
transaction is in the journal before any frame goes.

A rollback never changes whether a zone is frozen. A freeze is a gate for the edit in progress, not
content of a generation. So a rollback of a zone that is frozen now is refused, and the message names
the thaw. A rollback to a generation that was made while the zone was frozen restores its records,
and the zone stays thawed.

A rollback to a generation whose zone the journal can no longer rebuild is refused, and the message
names the zone.

The journal of a zone outlives the zone. A deleted zone keeps its journal while a kept generation
holds the zone, so a later rollback to that generation finds it. Once no kept generation holds the
zone, the journal goes.

A zone created again with the same id finds that journal, whatever creates it: `tadoru zone import`,
`POST /api/zones`, the watcher with a directory made by hand, or `tadoru config apply`. Any
generation that adds a zone id whose journal is kept appends a base transaction, and the new
generation takes it as its base. So the
transactions of the deleted zone never replay onto the new file.

The prune (ADR-151) drops the transactions at or below the lowest floor of the chain of the journal
under each kept revision, and the lowest base mark that counts. A freeze is never pruned while the
zone is frozen, because a frozen zone gets no checkpoint and no kept base reaches the freeze. A
pruned thaw leaves a zone that is thawed, which is its state. So the prune keeps the sequence of the
journal whole, and the frozen state needs no rule of its own. It copies the rest to
`updates.jnl.prune` outside the lock of the applier, and appends the last frames under it. It
renames the new file over the old one and syncs the directory, and only then records the new base
in the ledger. Where that sync fails, the zone takes no update until the next start. So a crash
cannot bring back the old file under updates that the new one already holds.

Each hold of the lock of the applier reads headers and no more. The first hold reads the header of
each journal and the ledger, and plans each zone. It also takes the end that each zone serves: the
place of its head, and the history of the journal up to it. A zone whose head is not at the journal
of its plan has no end to copy to, so its plan leaves it alone as unsettled. Outside the lock, the
prune counts the octets that each plan drops, and so finds whether the zone is due. The copy of the
chosen zone also comes outside the lock. The last hold plans that zone again from its header, and
reads the frames past the end of the copy. So that hold stays bounded by the frames that land during
the copy. Review found a first version that read every journal whole under the lock.

The copy and the count of the octets read the journal a frame at a time, as ADR-151 says, with
`zone::journal::Frames`, which holds one frame in memory. It reads each record of a frame, checks it
against its octets and drops it. So it holds one decoded record too, and no list of records. A frame
gives its sequence, its checksum, its offset and its octets (ADR-171). The copy writes each frame as
the file holds it, stops at the end that the zone served at the plan, and syncs once. A file of the
same journal that ends before that end, or that holds another history there, lasts as damage does. A
delta measures the length of the file first, and reads the frames up to that length alone, so a
frame that lands during its read is the next round's. The append of a delta reads the same range
again, and the range must end at the same frame. The copy keeps the history of the new journal as it
writes, so the head moves to it with no list of frames. The plan review found a copy that followed a
growing file, a list of each frame in memory, and a reader that took up to 4 GiB for one damaged
length.

A damaged frame where the copy reads is no change under it. It stays until an operator cuts the
journal. So the prune gives the tick up with `Pruned::Damaged`, and puts the zone behind every due
zone that has no damage, the zones that gave up a tick included. It does not read that journal again
for an hour while the file keeps its inode and holds no fewer octets, and each read that finds the
damage warns. `manual/troubleshooting.md` names the warning. Review found a damaged zone that held
off a zone that gave up, and a damaged journal read again at each tick. The frames at or below the
end that a zone serves are synced and only grow while the journal keeps its id, so a file of that id
that ends early or holds another history there lasts too (`Lasting`).

The prune reads its copy again before the head moves to it (ADR-151 point 4 step 6). After the
copy, outside the lock, it reads the copy whole, a frame at a time (`Copy::check`). Under the last
hold, the delta measures the file first, and a tail past `DELTA_OCTETS` lets the lock go before any
frame of it is read, so the round after copies it outside (`Copy::delta_within`). After the last
append, the prune reads the frames of that append again, and no more. The copy must
hold the header, the end and the history that it wrote, and nothing after them. Otherwise the prune
gives the copy up, and a later tick tries again. After the rename and the record of the new base,
the prune checks that `updates.jnl` is the file that it read, by its device, its inode and its
length, and that it holds the header of the copy (`check_renamed`). Last, the name, read with no
link followed, must still give the file that the check opened, so a rename of another file over it
after the open fails the check. That compare holds on Unix targets alone, where a file has a device
and an inode (ADR-172). Only then does the head move. Otherwise the prune stops the zone in this
process under the same hold, as a journal that differs from what this process wrote (ADR-172), with
its head unsettled at its place and the cached bound where it stays. A head left unsettled alone let
the next generation replay the file and serve it (RJGA-001). Review found the head moved on what the
copy kept alone, then a read of the whole new journal under the lock, and then a tail of any length
parsed under it. The check after the rename reads no frame, so it does not catch a write of the same
length to the same file after the check of the copy (review JFG-002). A read of the whole journal
under the lock can catch it later, where the change is in the file when it reads (ADR-172). Each
update reads the journal whole through `bound` and refuses one whose history is not the history of
the head. A reading of a generation, a checkpoint, a freeze and a thaw holds the head the same way
before it takes a new one, and stops the zone where the file differs. A change of `zones/` by
another process while the server runs is outside what the server guarantees. A gate of the zone for
a read of the whole renamed journal outside the lock was weighed and not taken: it refused every
writer of the zone at each prune, and a change after its read passed all the same. A head set
unsettled for that read was not taken either: while a zone has an unsettled head, every update of
another zone replays that zone from its files and its journal under the lock (`held_replays`), and
its own updates answer SERVFAIL.

A copy that a failure or a crash left is deleted
by the copy itself, or by the next start, which sweeps the directory of every zone and never touches
`updates.jnl.new`. The timer of the checkpoints runs the prune after its checkpoint, at most one
zone a tick (`ConfigManager::run_one_due_prune`), and the server makes `prune.lock` at its start.

### Backup and restore

A backup beside a running server (ADR-027) is another process, and it takes no lock that a command
wants (`03-config-store-and-api/14-backup-restore.md`). So the order of its copies keeps them
consistent: `control.sqlite` first, then the generation, then the journals. The backup holds
`prune.lock` shared from before its copy of `control.sqlite` to after its last journal, and the
prune takes it exclusive, so no prune runs while a backup copies (ADR-151). A journal only grows
while the backup copies. So every number that the copied ledger or the copied generation names is
in the later copy of the journal.
The order of today copies the journals before `control.sqlite`. The ledger can then name N + 5
while the copied journal ends at N, and a restore loses those five updates without a word.

A start can find a journal that ends below a mark of the active generation. It can also find one
that ends below an outcome of the ledger with its journal id. It then takes the path of a lost
journal (ADR-079): the zone stops. A cut keeps the frames that the copy holds, and a remake keeps
none. Today's archive carries no journal, and the order above is that of the backup task. On a new
machine, the generation of a restore lists each zone that the archive's revision marked or listed.
It also lists each zone whose journal made under that revision is lost. Such a zone serves its files
and takes no update until a remake.

A restore owns the journals. It replaces each journal that the archive carries, removes each journal
that the archive does not carry, and syncs `zones/`. Otherwise a journal left from after the
backup replays onto the restored file. The zone then serves names that the restore was meant to
undo. `03-config-store-and-api/14-backup-restore.md` gets a note in the same commit.

### Aging

ADR-156 decides the design, and the aging tasks of `10-dynamic-updates-later.md` build it.

As built so far (A1a2 to A4c2, and A3a1 to A3a4):

- `Zone` keeps `times`, a map from the identity of each served record (`RecordKey`) to its time. The
  marks of the files give the times, each turned into the identity of its record before the compile
  moves records into cuts and glue. A change of the zone that keeps its records keeps the times, a
  stop clears them, and a removal and a turn off drop the time of their record
  (`Replaying::remove_as_written`). A zone keeps only the times of the records it serves.
  `Zone::times` gives them in canonical DNS order: the owner by RFC 4034 section 6.1, then the type
  number, then the canonical data. That is not the order of the export. `Zone::time_of` reads one by
  identity.
- A time is a `zone::Refreshed` (A1b1), whole seconds from 1970-01-01T00:00:01Z to
  9999-12-31T23:59:59Z, the range of a mark, so no zone holds a time that its file cannot keep.
  `Zone::keep_times`, which each constructor of a zone with times calls, keeps a time only for a
  record that the zone serves and that is no SOA. The journal reads a time as a number, because a
  frame of another build can hold any, and the replay refuses one out of range with `TimeRange`.
- The text bound of ADR-094 counts 32 octets more for each timed record (A1b2), what its mark adds
  to its line: `Zone::record_text_bound` takes the time of the record. `Change::text_bound_after`
  takes the zone before and judges the adds after the removals, as the replay does. An add of a
  record that the zone serves as written, which the change does not remove or turn on, is a time
  change: its line stays, and its mark comes, goes or stays. So a set on a static record adds 32
  octets, a clear takes 32 away, and a new time adds nothing. A record turned off has no mark.
  A change has no flag per record, so a record that it removes off and adds again is a turn on,
  with no mark, and `Transaction::change` writes it as one. A frame of another writer can delete
  a line while off and add its record again as new with a time. The replay serves that record
  with its time, as point 2 of ADR-156 reads the adds after the removals, and the bound of the
  zone counts its mark. No change writes that add, so `Change::text_bound_after` has no change for
  it. The check of the bound in the fuzz target `replay_fold` and in `tests/regressions.rs`
  (`tests/support/replay_rules.rs`) keeps that add out of the change, and counts its line and its
  mark by hand.
- `Change.times` is a `zone::Times` (A1b4): one time per record by its identity, in canonical DNS
  order, built by `Times::new`, which refuses a record twice. So the order of a list never decides
  which time a frame writes. The field is the crate's, and `Change::with_times` is the one way to
  set it from outside: it refuses a time for a record that the change does not add as written, and
  a time on the SOA. It takes a time on a record that the change turns on, which the change of a
  checkpoint carries for rule 9 of the document. It does not see the records that a zone holds
  off, so a writer that builds a change against a zone checks that. `Transaction::change` refuses
  a time that no `Addition::New` of its frame carries, a turn on or a record not added, with
  `JournalError::TimeUnwritten`, so no frame drops a time without a word, and `Zone::applied` sets
  a time only where the frame carries it. Review found the field open to any writer (B3C-002,
  B3C-003). The change of a checkpoint carries the times of its head since A2b-4, for the text
  alone: it is written into `records.zone`, and no frame of the journal holds it.
- `Zone::time_change` (A1b5) gives the change of times alone that sets or clears the time of each
  record of a list, and the zone after it. It checks the whole list first: a zone that this build
  serves itself, a record of another class than IN, a record that the zone does not serve as
  written, the SOA, and a record named twice are refused. Then an entry that changes nothing goes,
  and the rest go in canonical DNS order, so two orders of one list write the same frame. The zone
  after is the zone with its times changed, with no replay or compile of its records, as ADR-156
  point 3 asks. Its frame is `Transaction::change` at the serial of the zone, and its replay gives
  the same records, times and serial. The replay compiles the zone again, so the case of the name
  that a name keeps, where its records spell it in two cases, and the order of the glue of one
  owner, can differ. A3 writes it for a refresh.
- The stale groups of a zone and their protection (A4a, `expire.rs`): one key of a group,
  `group_of`, which A3 reads too, puts the A, AAAA, PTR and DHCID records of one name in a group and
  every other record alone. A group is stale where the clock of aging is at or past the deadline of
  its newest timed member, the protected members included, and the deadline is the time plus both
  intervals, with checked arithmetic. A stale group removes its timed members that no protection
  keeps, and a static member never ages. The protection is judged on the zone before the sweep: the
  NS records of the apex and the addresses of the servers that they name inside the zone
  (`ns-address`), and the NS records of each cut and the addresses of their servers inside the zone,
  glue or not (`glue`), the first rule taking a record that both name. A DS record can age. A sweep
  never removes an NS record of a cut, because that can leave its glue below no cut, which the zone
  refuses: the removal of a delegation needs a design of its own. ADR-164 decides it (A4P-001).
- One sweep of a zone (A4b1 and A4b2, `Zone::expire`) is pure: the zone, the intervals, one time
  of the clock of aging, the serial scheme and the time of the serial in, a `Sweep` out. A zone
  that this build makes itself, one turned off, one stopped and one frozen take no sweep
  (`NotSwept`). The stale groups go whole, the oldest first by their newest member, then in
  canonical DNS order by the least timed record of the whole group, its protected members
  included (A4C-003). They go while the removed records stay within 1,000 and the frame within
  1 MiB, both bounds taken in. The octets are those that `Transaction::write` writes: the header,
  the SOA before and after, and each record taken. A group that the journal format cannot hold in
  a frame of its own, a count and a length of a u32 (A4P-002), is kept (`Kept::bound`), and the
  sweep goes on (A4C-005). No zone of this build reaches that limit. The first other group that
  does not fit waits with every group after it (`Kept::left`), but where it is the first group
  taken it goes alone. The change removes the SOA as the zone holds it, then the records taken in
  the order of the zone, and adds the SOA with its serial moved once by the scheme at the time of
  the serial, not the time of the clock of aging. Where the zone after breaks a rule of a zone,
  the sweep removes nothing and gives the change that it meant to make
  (`SweepOutcome::Refused`). A removal that does not take is `NotSwept::Unreplayable`. `Kept`
  counts the protected stale records too. The clock, the graces and the writer are A6a to A6c, so
  nothing an operator sees changes yet.
- The fuzz target `zone_expire` (A4c1 and A4c2) holds one sweep to a model of its own of ADR-156
  point 8 and ADR-164: the protected records, the stale groups, the order, both bounds and the
  kept counts, with the change, its frame, its octets, its replay and the bound of its text. A
  refusal is right only where the replay of the change of the model breaks a rule, with the same
  error. Generated lines of one age or of many, and large TXT records, take a sweep past 1,000
  records and past 1 MiB. A second sweep of the zone after, two reads of one input and the other
  order of the lines hold it to one answer.
- The time of a new record (A3a1, `update.rs`): `Working::add` keeps the identity of each add past
  its rules, one that takes effect and a repeat add that changes nothing. A SOA, an add that a rule
  of an alias ignores, and an add of a record held off are not in it. `Zone::update_aged` takes one
  reading of the clock of aging, `AgingNow`. In a zone with `[update.aging]`, each record that the
  change adds, that the update traced, and whose identity the zone before did not serve, takes the
  time of a `Running` or a `Held` reading, and none for `Unavailable` (ADR-165). Its key is not
  among the removals of the change, which holds every replacement, so the check costs one set and
  no scan of a name. A replacement keeps its carried time (A1a4) inside the no-refresh interval,
  with a held clock and with none.
  `Zone::update`, which ACME calls, and `Zone::edit`, which the API calls, never age a record.
  `Zone::applied` takes an add of a record that it serves as written after the removals as a time
  change where the change gives it a time, as the replay does, and refuses it otherwise as
  `Unreplayable`. The wiring of the clock comes with A3b, so nothing an operator sees changes yet.
- The no-refresh gate (A3a2, `Zone::update_aged`): a refresh is a record in the trace that the zone
  serves before and after the update, by its identity: a repeat add, a delete and an add, or an add
  at a new lifetime. Where the reading is `Running`, it moves the time of a timed record to the
  reading once the time plus the no-refresh interval, as seconds with checked arithmetic, is at or
  before the reading. A time in the future stays, and a static record stays static. A record whose
  time moves and that the change does not add joins the change as the zone serves it, a time change,
  after the record adds in canonical DNS order. The record comes from the sets after the changes, so
  a record that a later change of the update deletes moves nothing, and a repeat add in another case
  moves the record as the zone writes it. So an update that changes no record writes a change of
  times alone at the serial of the zone (ADR-156 point 3), and one that changes records carries its
  time changes in the same frame. Each record is a group of its own until A3a3 groups the records of
  RFC 4703: the gate of A3a3, below, replaces the gate of one record.
- The groups of a refresh (A3a3, `Zone::update_aged`): the A, AAAA, PTR and DHCID records of one
  name are one group, as `group_of` of the sweep keys them, and a record of another type is a group
  of its own. Each traced record that the sets still hold after the update triggers its group: a
  refresh, static or timed, or a new member. The snapshot of a group is its timed members in the
  zone before that the sets still hold, so it comes after the removals and before the adds, and the
  order of the adds changes nothing. Where the clock runs and the snapshot is empty or its newest
  time is out of the no-refresh interval, every timed member of the snapshot that a rule of the
  sender covers at that name, by type, over the transport of the update, moves to the reading
  (ADR-167), and a static member stays static. The rules of the sender are taken once for the
  update, as `Zone::allows` takes them, and the answer of each owner and type is kept, so a group of
  50,000 asks the rules four times at the most. A group of RFC 4703 reads its name once per update,
  and the checks of a change of times alone read each name once (`Zone::served_as_written`). One
  repeat add can move a whole group of RFC 4703, so a frame of an update is bounded by the zone, not
  by the bound of the sweep.
- The fuzz target `zone_update` holds `Zone::update_aged` to a model of its own (A3a4), where the
  text of an input holds a line `;aging` with the reading, the hours of the no-refresh interval and
  the time. The model keeps the time of each record that the zone serves before and after by its
  identity, stamps a new record with a running or a held time, and moves the timed records of a
  group that an add triggers where the newest of them is out of the interval, each that a rule of
  the sender covers over its transport (ADR-167). The target compares the times exactly, holds
  every moved time to a reading of the policy of its own, and replays the frame of the aged change
  from its bytes.
- A change of times alone passes the room of ADR-094 where it does not grow the bound, a new time
  or a clear, and its export after is no longer than the export before and still fits one master
  file and the set (A1b6, ADR-156 point 3). So a zone past a cap by its bound takes a refresh, and
  a zone past a cap by its export takes none, because its checkpoint would not fit. A set on a
  static record grows the bound by 32 octets and meets the caps as any change does.
  `Change::changes_times_alone` says whether a change is one, with each record of class IN, as the
  replay takes it. No writer sends one before A3, so nothing an operator sees changes yet.
- The replay and the fold read the times of a frame. An `Addition::New` of a record that the zone
  serves as written after the removals sets or clears its time, and one of any other record adds it,
  with its time or none. The SOA is never a time change. A time on `TurnedOn`, on `AddedOff`, on a
  record held off, or on a record that the same frame adds or turns on is `TimeNotNew`. A second add
  of a record that the frame adds or turns on is `Held`. A time past 9999-12-31T23:59:59Z is
  `TimeRange`, and a time on the SOA is `TimedSoa`. A frame at an equal serial changes times alone:
  no removal, no turn on or add off, and every add a time change, else `SerialNotAhead`. Where the
  serial moves, an add of a record that the zone holds at another lifetime or in another case of the
  owner is `Held`. A second time change of one record in a frame is `Held` too (A1b2): no writer
  writes one, and the bound of the text counts each time change once. Review found two sets of one
  record replayed last wins (B1C-003).
- A replacement with the same identity carries the time of the record (A1a4): a new lifetime, or
  another case of the owner or of a name in the data, by an update or by the API. `Change.times`
  holds the time of each added record that carries one (`Change::carry_times`), the zone after
  takes it, and `journal::Transaction::change` writes it on that `Addition::New`. That is the only
  time that a writer writes before A3, and A3 waits for A2b, as the maintainer ordered on
  2026-10-22. A replacement with another identity, such as a CNAME with another target, carries no
  time.
- The export writes the mark of every time since A2b-3, each on the line of its own record. A
  checkpoint writes the time of each record of the zone at its head since A2b-4. The change that
  it writes into the kept layout (`change_between`) carries the times in the forms of the frames:
  the add alone of a record whose time moved, with its time or none, and the time of each added
  record, of a new lifetime or turned on. So a kept line takes its mark, changes it in place, or
  loses it, and a line whose time the zone dropped, after a delete and an add of the same record
  or a turn off and a turn on, loses its mark. The checkpoint takes a kept text only where it
  reads as the head with the same time of each record (`same_checkpoint_state`), and the export
  otherwise. A thaw, a rollback and the warning of a serial that stays compare the records alone
  (`same_records`), so a change of times alone is no change of records for them.
- A build before A1a stops a zone at a frame that carries a time (ADR-156 point 4). From A1a4 a
  zone whose files hold a `;refreshed=` mark writes such a frame on a new lifetime or another case,
  whether or not it has `[update.aging]`. So before an older build is installed, each such zone
  needs `tadoru zone checkpoint`, which `manual/configuration.md` says.

- A zone keeps a time per served record, by its identity, in canonical DNS order. The journal
  carries it in `Added.refreshed`, with no new format, and only `Addition::New` carries a time:
  - an `Addition::New` of a record that the zone does not serve adds it with its time
  - an `Addition::New` of a record that the zone serves, the same as written, sets its time, and a
    zero clears it
  - a new lifetime is a removal and an add, and the add carries the final time
  A transaction keeps the serial equal only where every added record is a time change and nothing
  is removed. A frame of notes alone, or of times and notes, keeps it too (ADR-334 point 4). The
  replay and the fold judge an add after the removals of its transaction, and a note after its
  adds (`11-console-parity/01-zone-editing.md`, "The notes in the journal").
- An update records the adds that took effect, and takes its refreshes from them. A refresh, or an
  add of a member with a time, moves the time of each timed member of its group. The gate reads one
  snapshot of the group, after the removals of the transaction and before its adds. So the order of
  the adds changes nothing.
- The sweep has the origin `aging`, and its commands are in the audit. It is `Payload::AgingSweep`,
  a writer of the journal path, with an id of 128 random bits.
  - The tick of the checkpoints runs the sweep, then the checkpoint, then the prune. At most one
    zone is swept a tick, and each zone once an hour. A zone passed over or failed is due again an
    hour later.
  - It computes its change before its row, and a sweep that removes nothing records no row.
  - It judges protection on the zone before the sweep. A stale group goes whole, but for its
    protected members.
  - It takes whole groups, oldest first, up to 1,000 records and 1 MiB. A larger group goes alone in
    a sweep of its own, or stays with the reason `bound`.
  - It is all or nothing: where a rule or a check across files refuses the zone after, it keeps
    every record, with one warning.
  - It passes over a zone that is frozen, off, stopped, at its files, unsettled, listed, or that a
    waiting command names.
- A clock of aging, anchored at a trusted wall reading and moved by the boot-time clock of the host,
  gives every time. A step of the wall clock by more than 5 minutes between two ticks holds it: no
  sweep, and no time moves. One quiet hour while the clock gate says `Synchronized`, or
  `tadoru zone clock resume`, moves the anchor. This clock is planned, not built. It is the zone
  clock of ADR-334, which the expiry sweep of a record shares. Tasks 16 to 18 of
  [Zone Editing](../11-console-parity/01-zone-editing.md) build it, and A6a adds the graces.
- `STATE_ROOT/aging.clock` keeps every piece of the state of aging, with a version. It holds the
  last aging time and the hold, with its start and the sum of its steps. For each zone it holds the
  start of an open outage, the end of its grace and a mark of a full grace. A change that lets a
  sweep run is on the disk before the sweep. The hold is in the file, so a restart during a hold stays held.
  The file fails closed: a node with aging state whose file is missing, does not read or cannot be
  written holds the clock until the resume.
- The record of a generation carries `aging_since` per zone. No record is removed before it plus one
  refresh interval, nor before the end of each grace that `aging.clock` keeps for the zone. An
  activation during a hold changes no generation: the end of the hold gives the zone a full grace in
  `aging.clock`.
- A rollback, a restore, a remake and a cut write the mark of a full grace before they commit. The
  next tick with the clock not held turns it into one refresh interval from then.

### What the operator sees

- A query log row for each update: the client, the zone, the code, and `update` as the kind.
- `dns_updates_total`, with a `result` label: `applied`, `unchanged`, `refused` and `failed`.
- `dns_journal_transactions`, a gauge per zone: the transactions after the base.

### The documents of phase 03

`04-command-write-path.md` planned `Payload::ZoneUpdate` as a command that makes a revision.
`03-generations.md` planned one mark per zone, and a rollback that truncates. Both change with
ADR-070, and each file gets a note that names the ADR, in the same commit as this design.

## Tasks

The open tasks that go past the exit criterion of the phase moved to `10-dynamic-updates-later.md`, as the maintainer chose
on 2026-10-16. Dynamic updates work with their policies, and this file keeps the tasks of that core.

Three lanes of these tasks can run at once, because they edit different files (AGENTS.md, step 2).
The core of the command applier is in `crates/config/src/command/`. Its lane takes the check of an
update, the reconcile, the binary and the move of the rules of a set out of
`validate`. The pipeline is in `crates/pipeline/`: the readers of a stopped zone, the client path,
and NOTAUTH with code 18. The zone is in `crates/zone/`: the tests of the rules with a stopped zone,
the loop and `Zones::unchecked`. Most other tasks edit `crates/config/src/command/updates.rs`, so
they run one after another in the first lane.

- [x] `dns_proto::Update`: the zone, the prerequisites and the update records, with the empty data of
      class ANY and NONE, and a fuzz target `update_parse`.
- [x] `Zone::update` with the two tables, the rules of section 3.4.2, one lifetime per set, the zone
      rules and the bound of 1,000 records.
- [x] A fuzz target `zone_update` holds `Zone::update` to the rule that a failed update returns no
      zone, and that an update that applies gives a zone that `Zone::read` reads back from its
      export.
- [x] The serial moves on a change and stays on a change of nothing.
- [x] `IpNet` in `dns-proto`, so the policy can live in `zone` (ADR-073).
- [x] The policy in `zone.toml`, held in `zone`, read and checked by `config`: `from`, `names`,
      `types` and `udp`, with `manual/configuration.md`.
- [x] The cover rules of the policy: every record of an update covered by a rule whose `from` holds
      the sender, the conditions held to `from` and `names`, a deletion of every set held to the
      types the name holds, the apex rule, and `udp`.
- [x] The pipeline branch for opcode 5, with NOTAUTH, REFUSED and Extended DNS Error 18 before the
      channel.
- [x] `UpdateRequest`, the channel, and the queue of 64 per zone with the deadline.
- [x] The random journal id in the header, and in the ledger beside the sequence of each
      transaction that a command wrote, with the highest sequence of each journal id. The outcome
      of an update writes them in the task of `Payload::ZoneUpdate`.
- [x] The tables of migration 5 of `control.sqlite` (ADR-079): `journals` with the zone, the header
      base and checksum, the order of recording, the remake flag and the in-place flag,
      `command_zones`, and `journal_links`. Each journal row before the migration is in place, with
      base 0.
- [x] The zones of migration 5 (ADR-079). `record_without_revision` takes the zones of a command,
      writes them in the transaction of its row, and refuses an empty list. `zones_of` reads them.
- [x] The journal rows of migration 5 in the store (ADR-079). `record_journal` writes the row of a
      journal with its zone, header base and first revision in one transaction, and refuses an id
      that `journals` holds. `record_in_place` records the file in place, and `journal` reads the
      row.
- [x] `made_journal` records each journal that it makes with `record_journal`, and in place once
      `Journal::create` returns. Where the record in place fails, `give_up_journal` removes the
      file of a row out of place. Where the row cannot be read or the removal fails, the zone takes
      no update until the next start. `record_first_revision` goes, and its callers use
      `record_journal`.
- [x] The links of migration 5 (ADR-079). One call records a journal that replaces another, with
      its link and its kind, in one transaction. A remake with no journal to replace records the
      journal as a remake and no link. It refuses a second link out of a journal, a link
      into a journal it recorded before, and a link between two zones. For a journal row with no
      zone, the writer of the link gives the zone, and the ledger records it. It refuses a remake
      that keeps a base, a checksum or a point. The rule on the base and the checksum belongs to
      the writer. The prune raises both, the file first (ADR-151), so no check of the table can
      hold it. Two reads give the
      journal that replaced another and the journal that another replaced.
- [x] The flag of a remake in the header of `zone::journal` (ADR-079), with its fuzz seeds and the
      doc comment of `Header::base`. A header says whether its journal is a cut or a remake, and of
      which journal. The reader refuses a remake with a point, a cut of no journal, and a journal
      that replaces itself.
- [x] The anchor, the chain, the floor and the rule that holds a pair (ADR-079), in one function of
      `config::journal`, from the standing of the zone in the running revision, the journals of the
      ledger and the header of the file. A test for each case: a cut, a cut of a cut, a remake, a
      cut after a remake, and a remake after a cut. Also a mark of an older generation, a header
      link that the ledger contradicts, two journals made under one revision, and a link to a
      journal of another zone.
- [x] A property test holds that function over random histories of marks, links, headers and
      ledger rows, against a model that knows the current journal and its floor.
- [x] `ControlStore::journals_of` reads the journals of a zone in the order of recording, with each
      row that names no zone, each row that the header of the file names, and each row of another
      zone that a link joins to them, with its link and its first revision. `chain::recorded` turns
      them into the `Recorded` of the chain function.
- [x] The lost reading in `config::journal::lost` (ADR-079). It takes the chain, the file as it
      reads, the pairs from the ledger, the marks and the heads, and whether a waiting command names
      the zone. It says whether the current journal is lost, and why. A test for each case of the
      lost rule. A mark whose pair does not count is no reason for a stop.
- [x] The start reads a lost journal by ADR-079: it stops the zone and writes nothing for it. It
      moves a header cut short of a journal not in place to `updates.jnl.torn` whatever the marks,
      where the ledger can be read and the journal is not lost. A test holds the move. Until the
      applier's task, a missing journal that the revision marks and that is not lost keeps today's
      stop.
- [x] `bound` and `zone_states` read a lost journal by ADR-079. `bound` refuses its updates and reads
      the floor, so a remade or cut journal takes updates. Until the applier's task, `bound` keeps
      refusing a missing journal that the revision marks and that is not lost. The health report
      names each zone that the start stops or leaves at its files, and a listed zone with an
      anchor no longer. A journal lost while the server runs is named by the applier's task.
- [x] A property test holds the reading over random lines of cuts and remakes, files and pairs: the
      update's own row in `bound` (no waiting command, and a test of `bound` with a waiting
      command), a zone made again (pairs of a journal that no line holds, which never count), and a
      cut below the head mark (a pair above a cut point). The mark is drawn at or above its header
      base, and the marks are among the pairs. The test
      `a_journal_not_in_place_is_recorded_before_its_append` holds a row out of place with no file,
      then a first journal of the same zone that `made_journal` made after it.
- [x] The design text of the replay, of `bound` and of `zone_states` follows the lost reading, and
      `manual/troubleshooting.md` names the lost journal.
- [x] The recovery keeps the commands of a zone whose scan is incomplete, and decides the others.
      It reads commands with no revision alone, and takes the places of a command from the journals
      of its own zones. Tests: a command of another zone, a command with no revision that names no
      zone, and a command with a revision that waits for no zone.
- [x] The scan judges each zone by ADR-079: a lost current journal, and the two reasons of a zone
      with no anchor. It judges a zone with no directory where the running generation marks or lists
      it or a waiting command names it, and each zone of the ledger where a command names no zone.
      Tests: a waiting update of a lost zone, and the two reasons of a zone with no anchor.
- [x] `journal::marks` moves the marks of a zone that the parent marks along the chain under the
      parent, by ADR-079. The marks move to a current journal that reads and is not lost, and that
      holds its floor and each mark of the parent whose pair counts. The base becomes the floor.
      Otherwise the zone keeps the parent's marks. A missing journal keeps them too, until the
      applier's task remakes a missing journal that is not lost. Tests: a cut below the head mark,
      a cut short of its point, a remake short of the ledger, a remake of a marked zone through two
      generations and a restart, a remake that does not hold its floor, and a ledger that cannot
      answer.
- [x] `journal::marks` marks a zone that the parent does not mark by the chain, by ADR-079. A zone
      whose journal is lost or does not read keeps the anchor as base and head where the records and
      the apex match the parent's, and is listed otherwise. Any other journal takes the first
      marking from its floor. A listing parent does not stop it where the floor is the header base
      of a remake made under that parent. It records nothing for a zone that the parent does not
      mark where the journal is missing and not lost, or its header is cut short and not in place.
      Tests: a cut of an unmarked journal, a generation made while a journal is lost, an edit of a
      lost unmarked zone, a remake of a listed zone with its file edited or missing, a journal of
      an anchored zone that does not read or is missing, a lost remake that keeps the anchor, and a
      ledger that cannot answer over a missing journal.
- [x] A rollback and a restore keep no anchor (ADR-079). Their generation lists each zone that the
      parent marked or listed, and each zone whose current journal under the parent is lost. It
      takes no first marking of a journal with history, and marks an empty journal at its base.
      Tests: a rollback and a restore over a lost journal. `manual/backup.md` says what a restore
      does to a zone with updates.
- [x] The applier makes its first journal in the order of ADR-079: `updates.jnl.new`, the row, the
      move into place, and the record in place. Before its check it finishes a journal that a crash
      left past step 2, and moves any other `updates.jnl.new` to `updates.jnl.replaced`. A journal
      that `made_journal` recorded but not in place is finished before its next append, and
      `give_up_journal` goes. Tests: a crash after each step, with a start before the update or
      not, a new journal that is not the current one, a write that fails, a journal that the ledger
      did not record in place, then a restart, then an update, and a torn create met by a
      generation, then a start, then an update. The design text of the create follows.
- [x] The applier makes a missing journal that is not lost again as a remake, and logs it. The
      remake comes after a check that writes nothing, and before the row of the update. Where no
      remake is made, `bound` refuses a missing current journal of a zone with an anchor. The start
      serves the files of a marked zone whose journal is missing and not lost, which ends the
      interim of the reading task. Tests: a header cut short of a journal not in place, a marked
      empty journal, a stopped zone and an unsettled head that get no remake, a waiting command
      that blocks it, a remake that fails and writes no row, and a retry of an activated update.
      The design text of `submit_update` and of `bound` follows.
- [x] `zone_states` names a zone whose remake the check refused for a kept command, or whose
      remake failed, until the next update that passes the check, an update that `bound` accepts,
      or the next start. `manual/troubleshooting.md` names that entry. Tests: a refusal for a kept
      command and a remake that fails, each named and then cleared. A deleted journal of a
      checkpointed zone waits for the checkpoint task.
- [x] The ledger writes the audit row of a journal command in the transaction that records its
      journal and link (ADR-079), so only the run that records the journal writes it. The row is
      `activated` and names the zone. Tests: the row lands with the journal and in the audit, a
      refused link writes no row, and an identifier recorded already and the origin of a dynamic
      update are refused.
- [x] `ConfigManager::decide_remake` decides a remake of a zone (ADR-079), for a run with the server
      stopped. It finishes first what an earlier writer left, as ADR-079 asks of a command, and
      stops where that finished a remake. A `.new` that holds no recorded journal, or not the
      current one, moves to `updates.jnl.replaced`. It then reads the zone again. It writes no
      transaction, runs no recovery and decides no waiting command. It refuses a zone that the
      running revision does not hold, a command with a revision that a start has not settled, a name
      that is not a directory in place of the zone, a `pending.jnl`, and a zone with an anchor that
      the start does not stop for its journal. A stop for a check of the set is no stop for the
      journal. With an anchor the remake replaces the current journal, and counts the known
      transactions past the floor that are gone, the point of a cut included. It reads the zone of a
      journal that the ledger records with no zone from its header, and refuses the link where it
      differs. It names each waiting command of the zone. Tests: each refusal, a lost journal, a
      missing one, a cut, a remake, a file of another zone, a row with no zone, waiting commands,
      and what an earlier writer left, a remake or not.
- [x] `replay_one` tells a stop for the ledger from a stop for the journal, and `decide_remake`
      answers a stop for the ledger as a failure. A read of the ledger that fails once inside the
      reading of the start reads as a lost journal, which is the safe side for a start and not for
      a remake. The start stops the zone as before, with the same reason. Tests: the highest
      sequences that fail behind a journal that replays, and the zones of a waiting command that
      fail behind a missing journal.
- [x] The decision of a remake of a zone with no anchor (ADR-079). It replaces the journal of the
      zone that the file holds, or else the last journal that the ledger records for the zone,
      where that has no link out, and names the highest sequence that the ledger knows of it.
      Tests: a zone that never had a journal, a journal in the file, a missing one, a row with no
      zone, a file of another zone, which names no journal of this zone, a damaged file, a file
      with the id of zeros or of a journal of another zone, a file that holds an older journal
      than the last, and the waiting commands.
- [x] The reader of a journal header refuses the id of zeros as the journal's own. A crafted
      header with that id became the current journal of an anchored zone, or the mark of a zone
      that a generation marked from it, and a remake would then link from it, which the ledger
      refuses. Tests: the reader, a generation, the start, an update and the remake over such a
      file, and the remake of a marked zone whose file holds a cut with that id.
- [x] The remake goes through the order of ADR-079, with its audit row (`make_remake`). Only the
      run that records the journal writes the row, and a refused run writes none, because the
      terminal shows the refusal. Tests: a crash after each step, then the remake again or a start
      and then the remake, with one row, a remake of a listed zone that then takes updates past a
      generation, and a restart after the remake that keeps an update.
- [x] `tadoru zone journal remake <zone-id>` runs the remake with the server stopped, and prints
      what it names. Its row has a new identifier for each run, and the origin `Api` with the name
      of the user. `manual/cli.md`, `manual/troubleshooting.md` and the storage layout follow.
      Tests: a remake with one audit row, a second run refused, a zone that is not held, and a
      root that another process holds.
- [x] The quiet checkpoint of a zone without an update policy, scheduled again at the start. The
      frozen rule and the refusal of a hand edit in the five minutes belong to `06-freeze-thaw.md`.
- [x] The checkpoint takes the zone that the server serves at the head of the journal, from the
      live snapshot, where the head of the zone proves it is at the head of the journal, and
      replays only where the two differ. It builds its files once. The benchmark found the replay
      from the base at about 1.6 s a transaction on a zone of 100,000 records, so the trigger at
      1,000 transactions held the lock of the applier for about 27 minutes.
- [x] The size trigger scales with the zone: a zone is due when the work of its replay, the size
      of the zone after each transaction past the base summed, passes 4,000,000, about 28 s of
      replay at a start. The limits of 1,000 transactions and 4 MiB stay as caps. ADR-081
      supersedes the numbers of ADR-070. The maintainer chose this over a flat 20, which would
      checkpoint a small DHCP zone ten times a day. Review found that a count times the records of
      the zone now let a shrinking zone escape, and that the replay had been counted twice.
- [x] The journal format in `zone`: the header with the random journal id, and each transaction
      with its length check and its checksum, written and read as bytes, with the fuzz target
      `journal_read`.
- [x] The file of the journal for the command applier, with `fsync` before the answer.
- [x] `Zone::replay` in `zone` applies one transaction of the journal, of kind change, to a zone,
      and gives the zone after it or the reason it does not fit: a record not of class IN, an added
      type that a zone does not hold, a serial that does not move ahead or differs before or after,
      a removed record that the zone does not hold as written, an added record that it holds, a
      freeze, a thaw, a base, a refresh time (a later task), a flag that does not fit the zone, or
      a zone that breaks a rule. `Zone::update` builds its zone by replaying its own change, so the change
      of an update, replayed onto the zone before it, gives the zone after it, which the fuzz target
      `zone_update` holds.
- [x] The start reads the journal of each zone after the base of its marks and replays it onto the
      zone it serves, and cuts a torn tail by the rules above. A journal that does not replay is
      damage. `ConfigManager::replay_and_publish` does it, after the recovery and the reconcile of
      the start: it replays, publishes the replayed snapshot, and then sets the heads of the
      replayed zones. A zone whose journal does not replay is stopped (the next task), and the log
      says why.
- [x] A zone whose files are known to be behind its journal is stopped at the start: it answers
      SERVFAIL, and the rest of the server starts. `Zone::with_stopped` marks the zone with its
      reason, the query path answers SERVFAIL for a name in it, an alias into it included, the zone
      takes no update, and the manager keeps the stop until the process ends or a generation deletes
      the zone, so a later generation does not serve the files either. The reconcile of the start
      serves each zone replayed, because its check of a generation replays each journal. A
      zone that the revision lists as unmarked, with a journal that is whole, torn at its end, or
      missing, serves its files and takes no update. So does a zone whose journal with history the
      ledger places under another revision or none. Each does so only where, if its journal exists,
      neither the ledger nor a head knows a sequence past its end and the ledger can be read.
      Otherwise the zone is stopped (ADR-078).
- [x] The health report names each stopped zone with its reason, and each zone at its files that
      takes no update: `/api/health`, the line of `tadoru health`, and the entry in
      `manual/troubleshooting.md`. The discovery report names the stop where the zone of
      `tls_server_name` is stopped, rather than asking for an A or AAAA record.
- [x] The ledger records a command that makes no revision: migration 3 of `control.sqlite` lets
      `revision` be empty, and `ControlStore::record_without_revision` records one. ADR-075 makes a
      change of the records of a zone a command that makes no revision, so the revisions count
      configuration changes alone, and the audit leaves out the rows of RFC 2136 updates.
- [x] `Payload::ZoneUpdate` in the command applier, recorded without a revision: `Zone::update` on
      the zone that the query path serves, held to its journal, the checks across zones through
      `Zones::with_zone` and across files through `cross_file::check`, the journal made where
      nothing knows of one, the transaction appended and synced, the new zones published, and the
      outcome with its place through `ControlStore::finish_in_journals`. It makes no generation.
- [x] The recovery of a command by its id in the journal. A command at `received` whose id is in
      the journal finishes `activated` with its place, before the recovery that discards a command
      at `received`.
- [x] `journal::marks` reads the order in which each journal was made, as the revision served when
      the applier made it, so a journal that was missing at a generation and came back is listed as
      `unmarked` rather than marked onto other records: a journal with history past the base of its
      header made before the parent is listed. The journal id alone does not tell it. The ledger
      keeps the revision served when the applier made each journal in `journal_first_revision`
      (migration 4, ADR-076), written before the file exists, and a first marking of such a journal
      needs that revision to be the parent's. A journal with history whose first revision the ledger
      does not know is listed too, and an append to it records none.
- [x] A journal that holds no transaction past its header is marked at that base as base and head.
      Where the ledger knows a sequence of that journal past the base (`journal_highest`), the
      journal is the old one cut to its header, and its transactions can come back and move the
      marks forward onto records that do not hold them. `journal::marks` asks the caller
      (`ConfigManager::knows_past`) before it marks such a journal as empty. Where the ledger or a
      head of this process knows a sequence past the base, or the ledger cannot be read, the journal
      takes the rules of a journal with history, which list its zone unless it was made under the
      parent onto the same records (ADR-077).
- [x] Each command that the binary makes for an update gets an id with a random 128-bit part
      (`command::update_command`), so two updates never share an id or the digest in the journal.
      Tests: two commands of one update get two ids, and the same add sent twice applies once and
      answers the second as unchanged, never as repeated.
- [x] `JournalMark` base and head in the generation. This closes the two open tasks of
      `03-config-store-and-api/03-generations.md` in the form ADR-070 gives them.
- [x] Each reader of the marks that exists says what a zone in `unmarked` means (ADR-074), and reads
      a mark through the chain of the zone (ADR-079): the recovery scan, the replay at the start and
      in the checks, the health report, `bound`, and the readers of a remake and a cut. Tests:
      `a_listed_journal_short_of_the_ledger_stops_the_zone`,
      `a_listed_journal_is_not_cut_and_must_be_its_own`,
      `a_journal_against_its_marks_or_listed_is_not_replayed`,
      `a_listed_zone_is_refused_whatever_its_journal_holds`,
      `a_remake_of_a_listed_zone_is_marked_from_its_floor` and
      `a_missing_journal_of_a_listed_zone_keeps_the_command_waiting`. The prune and the test of a
      dynamic zone read it in their own tasks below.
- [x] The checkpoint through `Document::apply`, with its two triggers. A checkpoint moves the base
      of the zone to its head, and `journal::marks` then gives the current journal its floor as the
      base. It clears the zone's entry in `unmarked`. A test holds the lost reading of a remade
      journal past a real checkpoint, and a test of the next update that makes the deleted journal
      of a checkpointed zone again.
- [x] The stop joins every writer of the configuration before `snapshots::settle`: the API, the
      updates and the checkpoint. `shutdown_timeout` can leave a writer on a blocking thread
      running, and it can publish a revision after the comment in `main.rs` says that nothing
      writes. The timer of the checkpoints is joined already. Found by review, and older than the
      triggers.
- [x] `JournalMark` holds the journal id.
- [x] The query log row and the counter `dns_updates_total`. The row has the column `kind` in
      `telemetry.sqlite`, from migration 9, and a line in `manual/query-log.md`. Each update writes one
      row and one count, also where its query goes while it waits. Updates stay out of the hourly
      statistics. Review found a cancelled update with no row, an hour of updates alone with an empty
      bucket, and a watermark that could pass a question it did not read.
- [x] A benchmark of `Zone::update` on zones of 1,000 and 100,000 records, and of the whole of step 3
      with a set of one million records, in `benchmarks.md`. Step 3 counts what `submit_update`
      does before it decides: the decode of the record of the live revision, and the open of an
      existing journal with its three syncs of directories and its read. The copy of the snapshot
      comes with a change alone. Also a checkpoint through `ConfigManager::checkpoint`, on the same
      zones. The binding step took about 1 ms of an update of 1.8 s, so a cache of the binding
      would save nothing: `Zone::update` took about 0.7 s and `Zones::with_zone` about 1 s. A
      checkpoint of the largest zone took 10.7 s after one update and 171 s after 100.
- [x] The command applier checks a generation against each zone as its file with its journal
      replayed (ADR-070). The replay runs from the new base to the new head, and writes nothing. The
      stops for a journal and then the replayed zones go into the unchecked set.
      `UncheckedZones::check` runs the rules of a set once on it, and `cross_file::check_zones` runs
      after it. A refusal of either refuses the generation. A zone that the generation lists, or
      that has no anchor, stays at its files. A zone that the start would stop for its journal is
      published stopped. A zone that the generation marks and changes, and that the start would then
      stop, refuses the generation. A reading that says nothing of the journal refuses it too. The
      generation publishes the replayed zones and sets their heads, so a zone takes updates after a
      generation. Tests: a forward added after an update removed its cut is refused, and the next
      change of `server.toml` still passes. A generation after an update serves the replayed zone
      and takes the next update. A damaged zone that the change does not touch refuses nothing, and
      is stopped. A change that makes the journal not replay is refused, for a zone held stopped
      too. A zone held stopped whose replay breaks a rule refuses an unrelated change. A replayed
      set that breaks a rule of zones is refused. A ledger, a journal file or a directory of it that
      cannot be read refuses the generation, and the zone keeps serving. The check writes nothing: a
      torn tail and a header cut short stay, and the start handles them.
- [x] `Zones::exit` ends a chain that enters a stopped zone, as the query path does, because that
      zone answers SERVFAIL for every name in it. So the target of an ANAME that leads into a
      stopped zone needs no route. Tests: chains by a CNAME, a DNAME and a cut into a stopped zone,
      and a served child under a stopped parent and the reverse. An update of another zone whose
      ANAME then enters a stopped zone passes.
- [x] A stopped zone takes part in the checks across the files by its name alone. It answers
      SERVFAIL for every name in it, and what it holds is not known. A `[[forward]]` at its name
      and a `[[negative_trust_anchor]]` inside it are refused as before. A forward inside it is not
      refused, and the ANAMEs of the zone need no route. `cross_file::check` keeps both halves, and
      `check_groups` and `check_zones` give each alone. Tests: each check with a stopped zone and
      with the same zone served. A loop over the zones of a set stops each in turn and never adds
      a refusal.
- [x] The start runs the checks of the zones across the files on the set that it publishes, after
      the replay. Each stopped zone counts by its name. Its passes count each replayed zone not yet
      kept as stopped. It refuses a set that breaks a check with every replayed zone stopped. The
      rules of a set run on the same set. `snapshot_of` and `validate` run only the rules of the
      names on the files, so no start refuses what it took before. Tests: a forward inside a zone
      with no journal and no cut there refuses the start. The start passes where the journal is
      damaged and the zone stopped. Two zones whose forwards need their own replays keep them,
      beside two zones whose replays break a check.
- [x] The check across the files runs only on the zones as the generation or the start serves
      them. `validate` runs the checks of the groups alone, for a generation and for a start. The
      check of a generation runs the checks of the zones on the set that it publishes. Each zone
      that it stops for its journal is stopped there, whether it replayed a zone or none. The
      recovery checks a staged generation with its own marks, as its check did. A rollback and a
      restore check each zone that they list at its files (ADR-079). So one whose forward needs a
      cut that only a journal holds is refused until the rollback and backup tasks. Tests: a
      forward at a cut that an update added passes, and the next start serves both. After the
      journal of that zone is damaged, a change of `server.toml` passes, and the start serves the
      rest. The recovery activates a staged generation with that forward. A rollback to it is
      refused while it lists the zone. A start whose final check refuses keeps the revision that
      its reconcile published.
- [x] The recovery refuses a generation left staged as the write path does, where it changes a zone
      whose journal the reading stops. It rebuilds the test of a changed zone from the manifest of
      the parent and the staged files, and shares it with the write path. Review found the recovery
      activating such a generation after the journal was damaged on disk. Tests: a crash before the
      flip, then a damaged journal of a changed zone, writes the command off and keeps the parent.
- [x] The test of a changed zone holds the `zone.toml` of the parent to its manifest. A staged
      file with the digest of the parent reads no file. Otherwise the file of the parent counts
      only where its digest matches. A change whose marks follow the parent refuses where it does
      not, because counting the zone as changed lists a good journal as unmarked. A rollback, a
      restore and the recovery count it as changed, so a rollback off a damaged generation works.
      Review found a rewritten file faking the old name of a zone. Tests: the spoof cannot answer,
      a rewrite with the staged file unchanged passes, and a rollback off a rewritten file
      activates. The recovery refuses a policy edit over a rewritten file where the journal stops.
- [x] The rules of a set read only the DNAMEs that the query path reads. A DNAME whose owner a
      deeper zone covers is hidden, because the deeper zone answers every name at and below it.
      So a hidden DNAME no longer refuses a chain or a zone below it. Review found a stop that
      exposed such a DNAME and added a refusal. Tests: a hidden DNAME before a long chain, and a
      zone below a hidden owner, both pass.
- [x] A stopped zone keeps its name alone in memory. `Zone::with_stopped` keeps its apex, its id,
      its policy, its SOA and the reason of the stop. It drops its records, because the zone
      answers SERVFAIL for every name in it. So the budget of records holds for the set as served.
      The check of a generation and the start apply the stops for a journal first. Then they run
      the rules of a set, as the check of an update does. A zone held stopped whose journal
      replays takes part with its replay. Review found that a stopped zone at its files could
      double the memory of the set. It also found an update that the next start refused. Tests: a
      stopped zone holds no record. An update that names a host of a stopped zone refuses no later
      generation, and the next start keeps the updated zone.
- [x] The guards and the tests of a stopped zone. A replay onto a stopped zone is a defect of the
      build, not a stop for the journal, and a cut refuses a stopped base. Tests: each structure of
      a zone is gone once it stops, an update of a stopped zone answers SERVFAIL through the ledger,
      and a damaged zone whose files break a rule with a replay refuses nothing.
- [x] The check of an update reads a zone held stopped whose journal replays with its replay, as
      the check of a generation does. So an update that conflicts with that replay is refused at
      once. Without this, the update passed, and every later generation was refused. The check
      replays the journal from the disk, only while such a zone exists. Review found it. Tests:
      such an update is refused, and an update that does not conflict passes.
- [x] The check of an update reads a zone with an `Unsettled` head that the reading stops for its
      journal by its name, as the check of a generation does. Its served copy stays only in the set
      that is published. Review found the update checked against the served records of such a
      zone. Tests: an update that conflicts only with the replay of another zone is refused, and a
      later generation passes.
- [x] The check of an update puts each held zone back in the set that it publishes by the `Arc` of
      the zone served, so a zone with an `Unsettled` head is not copied under the lock of the
      applier. `zone` gives a method that takes the zones of one set into another by their `Arc`.
      Review found a whole copy of such a zone per update. Tests: the published set shares the
      zone with the set before, and holds the same records.
- [x] The readers of a stopped zone take their answer before they read it. The flattening lookup
      routes a chain as the query path does. So a stopped zone at `arpa` does not fail a chain
      into `resolver.arpa`. The check of an update refuses an update over HTTPS first, then runs
      the policy, and then answers SERVFAIL for a stopped zone. So a stopped zone answers as a
      served one wherever the policy decides, and no update of it writes a row. Tests: both cases.
- [x] The check of rebinding reads a name under `resolver.arpa` in the built-in zone first, as the
      query path does. Tests: an alias to `_dns.resolver.arpa` beside a zone at `arpa` passes, and a
      `[[forward]]` for `arpa` with the check off no longer makes an alias into `resolver.arpa` lead
      inside, each with a control.
- [x] The reconcile of the start is such a generation: a reconcile that publishes serves each zone
      replayed, or stopped for its journal, before the replay of the start. The check of a
      generation already does this. So the task holds it with tests. It also corrects the text that
      says the reconcile publishes the files alone. The replay of the start keeps what it decides
      and publishes again. Tests: a reconcile that publishes serves an update of the journal, and a
      stopped zone, before the replay of the start.
- [x] The policy is checked again under the lock of the applier, against the zone served.
      `Payload::ZoneUpdate` carries the sender and the transport, so a rule that a generation
      narrowed or removed while the update waited refuses it. Tests: a rule removed while an
      update waits refuses it, a rule kept lets it pass, and UDP without `udp = true` is refused
      under the lock.
- [x] Tests of the policy under the lock that need a crafted state: a refused update still
      finishes what an earlier writer left, and a delete reads the types that the name holds under
      the lock. The check of the policy takes the lock guard as an argument, so no test of a race
      is needed.
- [x] Each rule of a set has a test with a stopped zone beside the same zone served: the budget,
      the DNAME rules, the chains, the alias targets and the ANAMEs. `cross_file` reads ANAME owners
      under `resolver.arpa` as the query path does. Tests: each rule, and an ANAME under
      `resolver.arpa` in a zone at `arpa`.
- [x] A stop never adds a refusal of a set. A loop over sets stops each subset of their zones, and
      a set that passes passes with more zones stopped. The fuzz target `zone_read` holds a zone
      stopped in a set of one. Tests: the loop and the fuzz case.
- [x] `Zones::unchecked` builds a set with the rules of its names alone: the count, the root, the
      reserved names and two zones at one apex. `Zones::check` runs the rules of the records on
      the set as it is. `Zones::new`, `with_zone` and `with_zones` run both, as before. No behavior
      changes. Tests: `check` gives each refusal that `Zones::new` gives, and `unchecked` keeps
      each refusal of names. The fuzz target `zone_read` holds the two equal.
- [x] `UncheckedZones::with_stopped` and `UncheckedZones::with_zones` keep a set unchecked while
      the stops and the replays go in, and only the consuming `check` gives the set to serve.
      `with_zones` runs the rules of the names again. Tests: each keeps the rules of the names, and
      the set after `check` equals the one that `Zones::new` builds from the same zones.
- [x] `zones::assemble_unchecked` builds the zones of a revision with the budget on the files and
      the rules of their names alone. `assemble` is it and its check, for `check_set` and `load`.
      Test: an MX at an alias of another zone passes `assemble_unchecked` and its check refuses
      it, and two zones at one apex are refused at once.
- [x] `UncheckedZones::iter` gives the zones of the set, as `Zones::iter` does, so a replay reads
      each zone at its files without a second compile. It reads single zones and no lookup of the
      set. Test: it lists each zone of the operator and each zone this build serves.
- [x] A forwarded or recursive answer whose chain enters a stopped zone answers SERVFAIL. This holds
      whether the check of rebinding is on or off, for a fresh answer, a cached one, and the chain
      that a failure of validation holds for a client with CD set. Each name is routed with the DO
      bit of the client, and the SERVFAIL keeps the source of the answer. Review found the upstream
      data reaching the client with the check off. Tests: fresh, cached, a chase, a held chain, and
      the DO bit, each with the zone served as the control.
- [x] `command::validate` gives an `Unserved` revision that holds an `UncheckedZones`.
      `snapshot_of`, the write path, the recovery and the start take it, and each checks the set
      where it built one before. No behavior changes.
- [x] The flattening task reads its ANAME owners as the query path does, through
      `Zones::covering_query`. So an owner under `resolver.arpa`, in a zone of the operator at
      `arpa`, is not flattened, because the built-in zone answers it. Review found the check of the
      route and the task reading the owners two ways. Tests: an owner at `resolver.arpa` and one
      under it are left out, and `www.other.arpa` is kept.
- [x] That guard also reads the names that the DNAMEs make of the question and the targets, under
      the bound of a walk, and the targets of SVCB and HTTPS records in AliasMode and in
      ServiceMode, for SVCB, HTTPS and ANY. For a question of type CNAME it reads the owner of an
      SOA in the authority section. Review found these passing with the check off. Tests: a bare
      DNAME, a DNAME with its CNAME, two DNAMEs in a row, a chain of DNAMEs past the bound, many
      unrelated DNAMEs, ServiceMode fan-out, HTTPS and SVCB in both modes and under ANY, an opaque
      DNAME, and the SOA of a CNAME question, fresh and cached.
- [x] A question of type CNAME reads the target of the CNAME at the queried name, beside the SOA
      rule, fresh, cached, stale and held for a client with CD set. Where the target is in a stopped
      zone, it answers SERVFAIL. The scrub drops the DNAME of such an answer and the cache keeps
      none, and both stay as they are, so a CNAME that a DNAME made into a stopped zone, or one
      cached by an earlier question of another type, is caught by its target. This is stricter than
      the query path, which answers a question for a local alias into a stopped zone with the alias.
      Review found such an answer passing, and found that keeping the DNAME in the answer opened
      more than it closed. Tests: fresh under a DNAME with no SOA, a CNAME cached by an A question
      and then asked for, with RD clear and from a stale entry, and a plain CNAME question, with the
      check of rebinding off and on.
- [x] The alias check of rebinding runs again, with the zones in force, on every answer from
      outside that holds a CNAME, a DNAME, an SVCB or an HTTPS record, as it leaves for the client.
      A change of the zones moves no generation of the cache, so an answer from the cache or a
      joined question kept a decision made from zones that changed. Review found it. Tests: a
      cached HTTPS record and a cached CNAME into a name that a change makes private are refused,
      and answer again once the change is undone. The cache keeps the entry: a drop raced with a
      resolution in flight, so review found it unsafe.
- [x] `DnsService::reload_zones` puts a new set of zones and a designation in force. It keeps the
      revision, the forwarders, the questions in flight, the cache generation and the flattened
      sets. Tests: a query answers from the new zone, the forwarder and the questions in flight
      are the same, and the revision does not move.
- [x] The binary sends each `UpdateRequest` to the command applier, one at a time and in order, on a
      blocking thread. It drops one that nobody waits for before it writes anything, and answers its
      code. It builds each command with `command::update_command`. It starts the channel after
      `ConfigManager::replay_and_publish` returns. Tests: an update applies and answers NOERROR, two
      identical requests answer applied then unchanged, a failed prerequisite answers its code, an
      abandoned update writes no row, the updates of a zone apply in order, and an unsettled zone
      answers SERVFAIL.
- [x] An update answers NOERROR only where the ledger holds a witness of its frame: its outcome
      row, a second try of it, or its place alone (`ControlStore::record_highest`). With none, it
      answers SERVFAIL, the one deviation from RFC 2136 here. Review found a NOERROR with no
      witness, which a lost tail after a power cut would lose without a trace. Tests: a witness by
      the place alone, a short frame of a witnessed update that stops the zone, and SERVFAIL with
      no witness.
- [x] The binary hands in `ConfigManager::with_zones_commit`: `Reload::commit_zones` reloads the
      zones and the designation with `DnsService::reload_zones`, and publishes the discovery report,
      because both read the address of `tls_server_name` from a zone. The manual drops NOTIMP, and
      says what NOERROR and a late SERVFAIL mean. Tests: the query path serves an update, the
      discovery report follows an update of the TLS name, and an update on the wire is served and
      survives a restart.
- [x] The rules of a set of zones run only on the set that a generation, the recovery or the start
      serves: the stops for a journal, then the replays, then `check`. A rollback and a restore
      check each zone that they list at its files, or by its name where its journal does not read.
      The write path runs its preflight after the check, as the recovery does. It keeps the budget
      on the files, which bounds the memory of the compile.
- [x] Tests of that task: an MX that names a host that an update turned from an alias into an
      address passes a generation, and the next start serves it. A set at its files that breaks a
      rule, which no journal mends, is refused by a generation, by the recovery of a staged
      generation, and by a start where no zone replays. A rollback to the MX is refused while it
      lists the zone, because the listed zone counts at its files.
- [x] A remake and a cut check the set that the next start serves after them: the zone at its
      files, or replayed to the point of the cut, and each other zone as the start reads it, with
      its stops. The rules of a set and the checks across the files run on it. A set that the start
      would serve only with another zone stopped is refused too. The check runs only for new work,
      after the finish of what an earlier run left. It replaces the check of the set at its files
      in their shared preparation. That check refuses a command where another zone breaks a rule
      that its journal mends. Review found that a remake can drop the journal that mends a rule, so
      the next start refuses. Tests: a remake is refused with the rule where the journal of the
      zone mends it. So is one of a zone stopped when the MX came, and one of a zone whose files
      another journal breaks. So are a remake that drops a cut that a forward needs, and a cut that
      keeps a breaking frame and drops its mend. A remake whose own record another zone's journal
      mends passes. A retry of an interrupted cut finishes. A remake that breaks nothing passes.
- [x] The two journal commands share their reading (`prepare_journal_command`): the finish of what
      an earlier writer left, the answer that the work is done, the refusals of a zone that the
      revision does not hold, a command with a revision that a start has not settled, a name that
      is not a directory and a `pending.jnl`, the reading of the start, and the waiting commands.
      `RemakeError` becomes `JournalCommandError`. No behavior changes, and the tests of the remake
      hold it.
- [x] `decide_cut` decides a cut of a zone at a point (ADR-079). The point is the last good frame
      of the file where none is given: the last whole frame before the first frame that does not
      replay or differs from a mark that counts. With no such frame, it is the frame before the
      damage, or the last frame of a journal that ends short. It refuses a point below the floor
      and one past the last good frame, a missing file, a file whose header does not read or that
      holds a journal other than the current one, and a zone with no anchor. It refuses a header
      base and checksum that the ledger does not keep, and a bad frame at or below the floor. It
      names the remake for each, except the point past the last good frame. It reads the zone
      of a journal that the ledger records with no zone from its header, and refuses the cut where
      it differs. It counts the known transactions past the point, and names each waiting command
      of the zone. Tests: each refusal, a damaged journal, one that ends short, and the count.
- [x] The cut goes through the order of ADR-079 (`make_cut`). Its header keeps the header base
      of the journal it cuts, and names the point and that journal. The frames up to the point
      follow, each with its sequence and checksum. The ledger records the link and the audit row.
      `Journal::write_new` writes a header alone, and the cut copies the frames that follow it with
      `Journal::copy_new`, as the file holds them (review RCB-003). The decision keeps the digest
      of the octets of the file that it read. The cut reads the file again first, and makes
      nothing where the file is missing or its digest differs. Tests: a crash after each step,
      then the cut again or a start. A cut journal starts and takes updates. That holds for a
      damaged journal and for one that ends short. It holds for one with a frame that does not
      replay, and for one with a frame that differs from a mark.
- [x] A cut can stop between the move of the old file aside and the move of the new one into place.
      That leaves the file missing and the cut not in place, while `updates.jnl.new` holds its
      kept frames. The lost rule then reads the journal as lost where the point is past the floor.
      The point of the cut counts as a known pair, so the recovery keeps a waiting command of the
      zone. Where the point is the floor, the cut keeps nothing past the files. The recovery then
      decides such a command as the cut does. So the cut names a waiting command and does not
      refuse it. It could not refuse it anyway, because the recovery keeps each command of a zone
      whose journal is damaged. Tests: a waiting command across the crash between steps 3 and 4,
      with a point past the floor and with a point at the floor. A second test makes a cut and then
      a generation, and the cut survives it. A third test checks the reason of the stop that a
      start gives after each step, for a damaged journal and for one that ends short.
- [x] `tadoru zone journal cut <zone-id> [--at <sequence>]` runs the cut with the server stopped and
      prints what it drops. `manual/cli.md` and `manual/troubleshooting.md` follow. Tests: a cut
      with `--at` and one audit row, a second run refused, a zone that is not held, a point past
      the good frames, and a root that another process holds.
- [x] NOTAUTH and code 18 only for a sender that a rule of the zone names: the `from` half. A
      stranger, a zone without a policy and a name of no zone get the same REFUSED, with no code.
      Done with the pipeline branch (`a_stranger_learns_no_zone`,
      `the_zone_decides_before_the_records`).
- [x] `Zones` holds `Arc<Zone>`, so a new set shares the zones that did not change.
- [x] `DnsService::handle` reads the opcode before `Message::parse`, and sends opcode 5 to
      `Update::parse`. Done with the pipeline branch, which needs it.
- [x] Notes in `03-config-store-and-api/03-generations.md` and `04-command-write-path.md`, and the
      owner of `updates.jnl` in `docs/00-project/05-storage-layout.md`.
- [x] `manual/zones.md` gains a section on updates: the policy, `udp`, and what a policy by
      address does not prove. `manual/troubleshooting.md` gains the refusals. Aging moved to
      `10-dynamic-updates-later.md`, so the section says that this build ages no record.
- [x] `docs/00-project/03-rfc-index.md`: RFC 2136 `partial` names no TSIG and no forwarding to a
      primary, both phase 12, and rows for RFC 4701 and RFC 4703. RFC 2136 went to `partial` with
      the pipeline branch, which answers sections 3.1 and 3.1.1.
      `manual/rfcs.md` gets the same change for the operator.

## Testing

- **`nsupdate -v` adds a record**, and the answer to a query a moment later holds it.
- **An update outside the policy is REFUSED** with Extended DNS Error 18, and the zone is unchanged.
- **UDP is refused by a rule without `udp`**, and accepted by one with it.
- **Each row of the prerequisite table** passes and fails with its code.
- **Each row of the update table** changes the zone as it says, over UDP and over TCP. A delete of
  class ANY with a type, such as `update delete host A`, gets a reply.
- **A crash before the base of a zone created again** starts with the base appended and no warning of
  a lost journal.
- **A failed prerequisite changes nothing**, though the update section holds valid adds.
- **The SOA and the apex NS set survive a delete-all at the apex.**
- **A CNAME add at a CNAME owner replaces it.** `nsupdate add www CNAME new.` over an existing CNAME
  leaves one CNAME to `new.`.
- **A CNAME add at a name with data is ignored**, and the response is NOERROR.
- **A set takes the new lifetime** of an added record.
- **The three DNAME rules of RFC 6672 section 5.2** hold through `nsupdate`.
- **A DNAME add above an existing name is REFUSED**, and the zone keeps the name.
- **A rollback across a change of ANAME target** restores the old target, through the written-out
  zone.
- **A delete-all at an ANAME owner keeps the ANAME**, and the prerequisite "name in use" holds at an
  owner with an ANAME alone.
- **An update that breaks a rule is REFUSED** and names the rule.
- **The serial moves once per update** that changes the zone, and not for one that changes nothing.
- **A crash after the append keeps the update.** A test kills the writer after `fsync` and before the
  outcome, and the start finishes the command from the journal with the outcome `activated`.
- **A crash before the append discards the command**, and the zone holds no trace of it.
- **A crash during the prune** leaves either the old journal or the new one, and both read whole.
- **A policy narrowed while an update waits** refuses that update under the lock.
- **A rollback of a frozen zone is refused**, and a rollback to a generation made during a freeze
  leaves the zone thawed and accepting updates.
- **A rollback moves the serial forward.** The rolled-back zone has the records of G and a serial
  ahead of the current one, so a secondary that polls the SOA sees a change.
- **A deleted zone comes back as it was.** Make generation G, update the zone, delete it, and roll back
  to G. The zone answers with the records of G and not with the later update.
- **A renamed zone rolls back.** Change the apex in `zone.toml`, then roll back, and the zone answers
  under its old apex with its old records.
- **A crash after the rename of the prune and before the directory sync** keeps every update that the
  zone accepted.
- **A rollback after a checkpoint uses the current file.** Checkpoint, roll back to an earlier
  generation, and the zone holds the records of that generation.
- **A crash between the rollback generation and its transaction** starts with the transaction
  appended.
- **A rollback to the oldest kept generation survives a crash.** Roll back to the generation at the
  edge of retention, let G be pruned, crash before the append, and the start appends the copy in
  `pending.jnl`.
- **A torn tail is cut.** A journal with half a transaction at the end, whose command is at
  `received`, starts with the whole ones.
- **A damaged length is not cut.** Flip a bit in the length of an answered last transaction, and the
  start stops that zone and keeps the bytes.
- **A deleted zone comes back with a newer serial.** Update a zone after G, delete it, roll back to G,
  and the serial is ahead of the last one the zone served. The same holds for a static zone that a
  hand edit changed before the delete.
- **A static zone rolls back as files.** Hand edit an included file of a static zone, roll back, and
  the zone holds the old file and no journal.
- **A deleted journal stops its zone until a remake.** A zone has base 812 and head 900 in its
  generation, and its ledger knows 900. Delete `updates.jnl` and restart: the zone answers SERVFAIL
  and keeps every file. `tadoru zone journal remake` says that 88 transactions are gone. The next
  start serves the files and takes updates. An update after that survives a restart before the next
  generation.
- **A deleted journal of a checkpointed zone comes back on its own.** A zone has base and head 812,
  and the ledger knows 812. Delete `updates.jnl` and restart: the zone serves its files. The next
  update makes a new journal.
- **A zone made again starts clean.** Delete a zone with updates, and remove its directory. Add it
  again under the same id: it serves its files and takes updates.
- **A static rollback leaves the later change out.** A static zone at base 10, an API change at 11, a
  checkpoint, then a rollback to the generation of base 10: the zone holds the records of that
  generation.
- **An update that breaks a check across files is REFUSED.** An update that deletes the NS set of a
  cut where a `[[forward]]` sits is refused, and the next change of `server.toml` still passes.
- **A rollback of a `unixtime` zone survives a crash before the append**, and the appended bytes match
  the mark.
- **A stranger cannot tell a held zone from one that is not held.** An UPDATE from outside
  `query_from` for a zone of this server and for a name of no zone get the same answer.
- **A cut survives a later generation.** Write 100 transactions, change `server.toml`, damage the
  50th, cut at the 49th, and the start serves the base with 49 transactions.
- **A cut journal starts.** `tadoru zone journal cut` at the frame before the damage brings the zone
  back with the transactions before it.
- **A forward added after an update removed its cut is refused**, because the check replays the
  journal.
- **A deleted static zone rolls back with its layout**, its comments and its included files.
- **A query during a rollback** gets the old zone or the restored one, never a mix.
- **A torn append after a full prune is cut.** Prune a journal to its header at sequence 1000, tear
  the append of 1001, and the start cuts it, because the header is the last whole frame.
- **The first update survives a power cut**, because the journal and its directories were synced
  before the zone accepted it.
- **A short header is damage where the ledger reaches past it.** A journal whose last whole frame is
  sequence 9, with a short header after it and a ledger outcome for sequence 10, stops the zone.
- **A damaged last transaction is not cut.** Corrupt the checksum of a whole last transaction, with
  its command at `received`, and the start stops that zone and keeps the bytes.
- **An update that breaks a rule across zones is refused.** An update that turns the target of an MX
  record in another zone into a CNAME is REFUSED, and so is the reverse.
- **An interval of aging below 1 hour is refused.**
- **Damage in the middle stops one zone.** The other zones answer.
- **A checkpoint keeps the comments** of the master file, and the zone answers the same before and
  after.
- **A rollback restores the records** of the earlier generation with one new transaction, and a later
  generation still restores its own records.
- **Aging removes a stale record** and keeps a refreshed one and a record from the file.
- **A clock that jumps a month removes nothing.** Step the wall clock forward a month: the sweep
  holds, and after the resume no record goes for one refresh interval.
- **The address of a name server never ages out.** A timed address at an NS target of the apex, and
  glue under a delegation, stay past both intervals.
- **Turning aging on removes nothing at once.** Records with old marks stay for one refresh
  interval after the generation that turns aging on.
- **A restart during a hold stays held.** Step the wall clock forward by ten minutes, and restart
  before the quiet hour. No sweep runs until one quiet hour after the restart.
- **A rollback gives a full refresh interval.** Roll back to a generation whose files hold old
  marks, and no record goes for one refresh interval after the rollback.
- **A new member joins an old group in any order.** At a name whose A and DHCID are past the
  no-refresh interval, add an AAAA and a second A in one update, in either order. Every timed member
  of the name takes the same new time.
- **A freeze outlives the quiet checkpoint and the prune.** Freeze a zone without an update policy,
  wait past five minutes, let the old generations age out, restart, and the zone is still frozen.
- **A zone created again over a kept journal starts clean.** Delete `lab`, import a new `lab` while
  the old journal is kept, restart, and the zone holds the records of the new file alone.
- **The standard DHCP add passes the example policy over UDP.** An RFC 4703 add with the
  prerequisite "name not in use", sent over UDP, is applied under the first rule of the example.
- **A rollback restores a record that was off.** Turn a record on and delete it, then roll back, and
  the `;off` line is back.
- **A DHCP renewal over eight days keeps the DHCID.** The replace update of RFC 4703, sent each
  day, keeps both records of the name, and writes one transaction past the no-refresh interval.
- **A restore removes a journal written after the backup.**
- **A re-add of a record from the file does not age it.** A DHCP update that adds a record that the
  master file holds gives it no refresh time, and the sweep never removes it.
- **A quiet checkpoint survives a restart.** Make an API change, restart within five minutes, and the
  zone is checkpointed five minutes after the change.
- **A refresh inside the no-refresh interval writes nothing**, where the record and its lifetime are
  the same.
- **A repeat add with a new lifetime inside the no-refresh interval** writes a transaction, and the
  set takes the new lifetime.
- **A crash partway through the append of a rollback** starts with the short frame cut and the
  transaction appended again, for a compensating transaction and for a base transaction.

## References

- `03-config-store-and-api/03-generations.md` and `04-command-write-path.md` - the plan that ADR-070
  changes.
- `04-zone-files.md` - `Document::apply`, which the checkpoint calls.
- `06-freeze-thaw.md` - the hand edit of a zone with a journal.
- `08-encrypted-transports/07-proxy-protocol.md` - the sender's address behind a load balancer.
- `12-zone-replication/00-phase.md` - TSIG, and the update policies by key name.
- [RFC 2136](https://datatracker.ietf.org/doc/html/rfc2136) - dynamic updates.
- [RFC 2181](https://datatracker.ietf.org/doc/html/rfc2181) section 5.2 - one lifetime per set.
- [RFC 1982](https://datatracker.ietf.org/doc/html/rfc1982) - serial arithmetic.
- [RFC 4701](https://datatracker.ietf.org/doc/html/rfc4701) and
  [RFC 4703](https://datatracker.ietf.org/doc/html/rfc4703) - DHCID.
- [RFC 3007](https://datatracker.ietf.org/doc/html/rfc3007) - secure dynamic update, which phase 12
  builds on TSIG.
