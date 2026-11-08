# Full Zone Transfer (AXFR)

Tracked in [#500](https://github.com/TadoruDNS/tadoru/issues/500).

## What

This server sends a whole zone to another server that asks for it: a full zone transfer, AXFR
([RFC 5936](https://datatracker.ietf.org/doc/html/rfc5936)). The other server is a secondary, such
as BIND, and it then answers for the zone too. A transfer goes over plain TCP, to the clients that
the `[[transfer.allow]]` rules of the zone name, and to no client by default.

This feature also builds the reader of a transfer: the part of a secondary that reads the stream of
messages and checks it. The secondary zone itself, with its file and its timers, is
`09-secondary-zone-types.md`.

## Why

The first exit criterion of the phase is a BIND secondary that stays in sync with this server. Every
build since phase 01 answers a transfer with REFUSED, so no secondary can copy a zone of this
server. IXFR (`03-ixfr.md`), NOTIFY (`04-notify.md`), TSIG (`05-tsig.md`) and XoT, zone transfer
over TLS (`06-xfr-over-tls-quic.md`), each extend a transfer. All four need the full transfer first.

A transfer is the first thing that follows the serial of a zone of this server. So the serial
witness of `01-serial-witness.md` lands before this feature. Each zone that this feature sends
already holds a serial that never went behind one it served. That rule holds inside half the serial
space from the first serial of its apex (ADR-191, ADR-194).

Inside a future cluster, zones replicate through the cluster log, and a transfer serves servers
outside the cluster alone (ADR-007).

## Spec

### The query (RFC 5936 section 2.1)

| Field          | Value                                                                  |
| -------------- | ---------------------------------------------------------------------- |
| QR             | 0                                                                      |
| OPCODE         | 0, a standard query                                                    |
| RCODE          | 0                                                                      |
| QDCOUNT        | 1: the apex of the zone, type AXFR (252), class IN                     |
| ANCOUNT        | 0. The answer section must be empty (section 2.1.3)                    |
| NSCOUNT        | 0. The authority section must be empty (section 2.1.4)                 |
| ARCOUNT        | 0, 1 or 2: an OPT record, and later a TSIG record (section 2.1.5)      |
| AA, TC, RD, RA | Mean nothing in the query. The server ignores them                     |
| Z, AD, CD      | The client sets them to 0, and the server ignores them                 |

### The answer (RFC 5936 section 2.2)

- The answer is a series of one or more messages.
- The first message begins with the SOA record of the zone. The last message ends with the same SOA
  record. No message between them holds that SOA record.
- The first message copies the question of the query. A later message copies it or leaves the
  question section empty.
- The records between the two SOA records come in any order and in any grouping. A client accepts
  every order. Each record goes once, and a client ignores a duplicate.
- Each message holds enough records to make its overhead small, up to what fits in one message.
- An error is one message with the code of the error and a copy of the question. It ends the
  transfer. Messages free of an error can come before it.

Each message of the answer carries these header values (section 2.2.1):

| Field     | Value                                                                            |
| --------- | -------------------------------------------------------------------------------- |
| ID        | The ID of the query, in every message                                            |
| QR        | 1                                                                                |
| OPCODE    | 0                                                                                |
| AA        | 1 where RCODE is 0                                                               |
| TC        | 0. A transfer is never truncated, and a client never reads the bit               |
| RD        | A copy of the query, as the RFC recommends                                       |
| RA        | 0, as the RFC recommends. A transfer is never recursive                          |
| Z, AD, CD | 0                                                                                |
| RCODE     | NOERROR. The RFC recommends NOTAUTH for a zone the server does not hold          |
| QDCOUNT   | 1 in the first message, 0 or 1 in each later one, and 1 in an error              |
| NSCOUNT   | 0                                                                                |

The size limit of a message over TCP is the two-octet length in front of it: 65,535 octets (RFC 1035
section 4.2.2). EDNS does not change that limit. Where the query carries an OPT record, the first
message carries one too, as the RFC recommends (section 2.2.5).

### What a transfer holds (RFC 5936 section 3)

- Every record of the zone at the serial of the SOA: the records that the zone serves, not the text
  of its file (section 3).
- The NS set of each cut, and its glue, as the zone holds them, even where they disagree with the
  child zone (sections 3.2 and 3.3). The server never asks another server for them.
- One serial names one set of records. An incremental transfer depends on that (section 3.2). The
  serial witness holds this rule (`01-serial-witness.md`).
- Compression keeps the case of each label (section 3.4). For the compression of a name, `a` and
  `A` differ, although the two match in a lookup. Names inside the data of a type follow RFC 3597
  section 4: only the types of RFC 1035 compress.
- A name that a cut or a DNAME hides below it is still in the zone, and goes in the transfer
  (section 3.5).

### Transport (RFC 5936 section 4, RFC 1034 section 4.3.5)

- A transfer runs over TCP. RFC 5936 does not define one over UDP (section 4.2).
- A connection can carry several transfers and other queries at once. A server must handle both
  (section 4.1.2).
- A client cancels a transfer only by closing its connection. Where the connection is closed
  remotely, the server cancels every transfer of that connection (section 4.1.2).
- A server closes a connection for its own limits, such as the number of connections. A request for
  a zone that the server does not hold gets an answer with a code, and the connection stays open.

### Who can transfer (RFC 5936 section 5)

The RFC asks four things of a general purpose server:

1. It restricts transfers to chosen clients.
2. It takes addresses and ranges, even though a source address can be forged. A VPN or a VLAN
   around the servers makes such a rule hold.
3. It lets an operator open transfers to every client.
4. It is not open to every client by default.

It also recommends TSIG or SIG(0) as the access rule of a general purpose server. TSIG is
`05-tsig.md`, and SIG(0) is out of scope.

### The client (RFC 5936 section 6)

A client uses a transferred copy only once the whole transfer arrived and passed its checks. Until
then it serves the copy it had. A copy that fails is deleted. The load of a new copy is one atomic
step, and the copy also survives a restart.

### IXFR answered with the whole zone (RFC 1995 sections 2 and 4)

An IXFR query asks for the changes since the serial of the client. Its authority section holds one
SOA record: the version of the client. A server that cannot send the changes sends the whole zone.
The form is the form of AXFR, and the question keeps the type IXFR (section 4). A client can hold
the serial of the server, or a newer one. Then the answer is one message with the SOA of the server
alone (section 2). Over UDP, an IXFR answer that does not fit is that one SOA, so the client asks
again over TCP (section 2).

### Serials (RFC 1982)

A serial is a 32-bit number in a circle. Serial S2 is ahead of S1 where the difference S2 minus S1,
modulo 2^32, is between 1 and 2^31 - 1. A difference of exactly 2^31 is undefined.
`dns_proto::is_ahead` holds this rule, and `zone::is_ahead` re-exports it
(`09-authoritative-zones/08-zone-defaults.md`, ADR-196).

A secondary polls the SOA of the zone at the refresh time, and transfers where the serial moved
ahead (RFC 1034 section 4.3.5). It never transfers a serial that is equal or behind.

## Design

### What lands here, and what waits (ADR-192)

This feature builds the serving half in full, and the reader of the consuming half:

| Part                                                               | Feature                       |
| ------------------------------------------------------------------ | ----------------------------- |
| The serial witness of ADR-095 Decision 12                          | `01-serial-witness.md`, first |
| The access rules, the decision and the codes                       | This one                      |
| The writer of the messages of a transfer, and the stream over TCP  | This one                      |
| The reader of a stream, with its fuzz targets                      | This one                      |
| IXFR answered with the whole zone, or with one SOA                 | This one                      |
| The BIND secondary test, and the transfer half of the witness test | This one                      |
| The changes of an IXFR                                             | `03-ixfr.md`                  |
| NOTIFY                                                             | `04-notify.md`                |
| Keys in a transfer rule                                            | `05-tsig.md`                  |
| A transfer over TLS and QUIC                                       | `06-xfr-over-tls-quic.md`     |
| The client exchange, the secondary kind, its file, its timers      | `09-secondary-zone-types.md`  |

This feature lands working. Its last code task opens transfers to an operator, and its own BIND test
and fuzz campaign run in this file.

Until that task, the listeners of the binary refused every transfer (decided on 2026-11-01). The
binary did not open the serial witness yet (task 7 of `01-serial-witness.md`), and ADR-191 puts the
witness before any transfer. So `server::tcp::serve_bound` and DNS over TLS served each connection
with `Transfers::Refused`: every query went through `DnsService::handle`, which refuses a transfer
at its check of the transport, with REFUSED and Extended DNS Error 18. A rule of `zone.toml` or of
`[zones]` was read and checked, and opened nothing. The task that opens transfers in the binary
turned the gate of plain TCP to `Transfers::Streamed`, with the manual pages and the transfer half
of the witness test, in a commit of its own right after the commit that opens the witness (decision
91 of 2026-11-02). DNS over TLS keeps `Transfers::Refused` until `06-xfr-over-tls-quic.md`.

The reader is pure, and it is the check that every test of the serving half reads its stream with.
Its production caller, the secondary, comes with `09-secondary-zone-types.md`. With the reader there
alone, the serving half needs a second, private checker in its tests. The parser of untrusted input
then gets no fuzz run for several features.

### The crates

No crate is added, and no dependency rule changes.

| Crate       | Gains                                                                                     |
| ----------- | ----------------------------------------------------------------------------------------- |
| `dns-proto` | `transfer`: `Pack`, the writer of the messages of a transfer, and `Reader`, the reader of a stream. `Record::wire_len`, `is_ahead`, and `heap_bound` of `Name`, `RData` and `Record` |
| `zone`      | `TransferRules`, `Zone::transfer_order`, `Zone::footprint`, `Zones::at_apex`, `Zones::descendants`, `Overrides::with_transfer` |
| `config`    | `[[transfer.allow]]` in `[zones]` of `server.toml` and in `zone.toml`, with checks and warnings |
| `pipeline`  | `DnsService::handle_stream`, `Streamed`, `Transfer`, the limits, the metrics               |
| `server`    | The TCP loop writes the messages of a `Transfer`                                          |
| `tadoru`    | `Settings::zone_transfer` from the checked configuration                                  |

`dns-proto` stays the wire format, with no IO. It already holds the reader of an UPDATE message
(`update.rs`), which is protocol logic over whole messages too. `server` stays a transport adapter:
it frames and writes bytes that the pipeline built, and decides nothing.

`Overrides::new` has eight callers in six files, in `zone`, `config` and `pipeline`. The rules of a
zone go in through `Overrides::with_transfer(self, rules)`, so none of those callers changes, and
the task of `zone` stays in its crate. `Overrides::transfer()` reads them back, beside
`query_from()`.

### The rules: `[[transfer.allow]]` (ADR-190)

A rule names who can transfer a zone. Inside one rule, every condition must match. Across rules,
any one rule allows. This feature has one condition, `from`: a list of networks in the forms of
`query_from`. `05-tsig.md` adds a second, `key`.

```toml
# server.toml: the rules of every zone that names none of its own
[[zones.transfer.allow]]
from = ["192.0.2.53", "2001:db8::53"]

# zones/example-com/zone.toml: the rules of this zone, in place of those of [zones]
name = "example.com"

[[transfer.allow]]
from = ["192.0.2.53"]

[[transfer.allow]]
from = ["198.51.100.0/28"]
```

The rules:

- No rule, no transfer. A server with no `[[transfer.allow]]` anywhere transfers no zone to any
  address, loopback included.
- The rules of `zone.toml` replace the rules of `[zones]` whole, as `query_from` does. A
  `[transfer]` table with `allow = []` closes one zone under the rules of `[zones]`, and so does a
  `[transfer]` table with no `allow`: a table that is there names the rules of the zone (review
  AC-003). In `server.toml`, `[zones.transfer]` with no rule is the default, no rule.
- A rule needs `from` in this feature, and `from` holds at least one entry. A file holds at most 16
  rules, and a `from` at most 64 entries. `config` counts the entries against
  `TransferRule::MAX_NETWORKS`, then reads each with `node::client_ranges`. `from` takes the forms
  of `query_from`, so `0.0.0.0/0` and `::/0` pass, where `[[update.allow]]` refuses them.
- The blocks of `[[zones.transfer.allow]]` go after every other key of `[zones]`. A key below a
  block is a key of the rule in TOML, and the reader refuses it as a key that a rule does not take.
- A refusal names the rule by its place, as `zones.transfer.allow[1].from` or
  `transfer.allow[1].from`. `manual/troubleshooting.md` has each message.
- The rules stand on a primary alone. A stub zone refuses them, with the message that names the key
  of a primary, as for `query_from`.
- A client can transfer a zone where three things hold:
  1. One rule of the zone allows it.
  2. Its address is inside the `query_from` of the zone. A transfer hands over more than any query,
     so a client that `query_from` refuses is refused the transfer too.
  3. Its address is inside the `query_from` of each descendant of the zone (decided on
     2026-10-27, widened by ADR-303 on 2026-10-30). A descendant is an operator's zone of this
     server, turned on, whose apex is strictly below the apex of the zone, at a cut or not, at any
     depth, a stopped one included. The transfer of the parent holds every record of the parent
     below that apex: the NS set, the DS set and the glue of a cut, and any record below a hosted
     zone that the parent does not cut. The query path answers those names from the descendant,
     under its `query_from` (`Policy::may_ask`). So the transfer hides them too: it refuses the
     whole parent. ADR-190 counted a child only at a cut, which left glue below a cut and records
     with no cut open (ADR-303).
- The address is the one that `query_from` judges: `QueryContext::client_ip`, the peer of the
  connection or the client that a trusted PROXY header names, read canonical.

The type is `zone::TransferRules`, a list of `TransferRule`. A `TransferRule` holds `from:
Vec<IpNet>` now. Its check is `TransferRule::allows(&self, requester: &Requester) -> bool`, the AND
of its conditions. `TransferRules::allows` is the OR of its rules. `Requester` holds the address
now. `05-tsig.md` adds `key` to `TransferRule`, and the name of the key that signed the request to
`Requester`. Neither type changes shape. `pipeline::Settings::zone_transfer` holds the rules of
`[zones]`, beside `zone_query_from`.

`query_from` stays an address rule in every case. A zone hidden from a network stays hidden from a
key holder inside it.

### The warnings of a revision

The check of a revision warns in five cases, and refuses none of them. `config::transfer::warnings`
gives them as values, each with its file from the config root: `server.toml` or
`zones/<id>/zone.toml` for a warning about the rules, and `zones/<id>/records.zone` for one about a
record. A zone keeps no file of a record, so a record of a file that `records.zone` includes is
named by `records.zone` too (review AC-006).

`Live::publish_after` logs them at the level `warn` once for each new revision, after the revision
runs. It decides that the revision is new under the publishing lock, so two writers of one revision
log once, and a writer held behind another logs after its own publication (review AC-005). The
lines come after the lock, so the walk of the records holds back no other writer. A revision logs
64 of them at most, and one more line counts the rest. An update of the zones alone,
`publish_zones`, logs none again.

| Case                                                                 | Warning                                                         |
| -------------------------------------------------------------------- | --------------------------------------------------------------- |
| The networks of the rules of a zone, together, hold a whole family | zone `<id>` can be transferred by every address of IPv4 (or IPv6) |
| Else, a network of IPv4 shorter than `/8`, or of IPv6 shorter than `/16` | zone `<id>` can be transferred by `<range>`, a network wider than a /8 of IPv4 (a /16 of IPv6) |
| Networks of the rules that the `query_from` of the zone does not cover whole | zone `<id>` transfers to `<ranges>`, and query_from refuses part of it (part of each) |
| Zones below the zone whose `query_from` does not cover networks of the rules whole | zone `<id>` transfers to ranges that zones below it refuse in part, so the transfer is refused there: `<child>` (`<ranges>`), ... |
| A zone with an ANAME that a rule reaches                             | zone `<id>` holds an ANAME, and no transfer carries it          |
| A record of a zone that a rule reaches, which fits no message on its own | zone `<id>` holds a `<type>` record at `<owner>` too large for a transfer, and `<n>` more such records |

The rules are OR'd, so the reach of a zone is the union of the networks of all its rules, and the
first two rows warn once per family. `05-tsig.md` decides what a rule with a key reaches, and tests
the family warning with keyed rules.

A list names 8 ranges at most and counts the rest, as "10.0.0.0/16, ... and 2 more". The zones
below a zone share one warning for the zone, with 8 zones at most and 4 ranges for each (review
AC-002). So a zone gives at most four lines here. A zone below is one of `Zones::descendants`: at
a cut or not, at any depth, a stopped one included, and none turned off.

"Covers whole" is a set question over prefixes: the union of the networks of `query_from` holds
every address of the network of the rule. It is the question of
`dns_proto::IpNet::union_covers(outer, inner)` (ADR-303). A call of it per network is too slow for
the largest legal set: 200 zones, 126 of them nested and the rest below the deepest, with 1,024
networks of rules and 64 entries of `query_from` each, make more than 17 million questions (review
AC-001). So `config::transfer` makes each list of `query_from` into sorted, merged intervals once,
`Coverage`, and answers each question with one binary search and no allocation. A property test
holds `Coverage::holds` to
`union_covers` in both families and at both ends of each. A list that a zone and the zones below
it share is searched once for the zone. A test counts the work of that largest set: 200 builds and
17,816,576 searches (review R-AC-002). That set nests 126 zones, as deep as a name of 127 labels
allows, and puts the other 74 below the deepest, which is the largest count of zones above zones
that 200 zones can make. Each search is a binary search over 64 intervals at most: some 100 million
steps, once per revision, for a set that nobody writes.

The check counts the size of such a record with three more parts: the question at the apex, an OPT
record, and the room that `Pack` keeps for the additional section. That room grows with
`05-tsig.md`, and the warning follows it. The verdict is the one of `Pack`: the record alone in a
first message with the question and an OPT record. A record of less than 16,000 octets fits
whatever the apex, so only a longer one is packed. The warning shows as the revision starts to run,
so an operator sees it before a secondary asks.

### The decision in the pipeline

The refusal of every transfer in `DnsService::decide` gives way to the decision below. It stays at
the same place, ahead of the recursion list, the blocking test and the zone lookup, for the reasons
its comment gives. A transfer is not a question about a name, so nothing about the name runs before
it.

The order of the checks:

1. The transport. Only `Transport::Tcp` carries a transfer. Every other transport answers REFUSED,
   with no Extended DNS Error over UDP, and with code 18 on a stream.
2. The shape of the query. An AXFR query with a record in its answer or authority section is
   FORMERR. An IXFR query needs exactly one SOA record in its authority section, at the name of the
   question. The additional section holds at most one OPT record and nothing else, until
   `05-tsig.md` reads a TSIG record there. Any other record there, a TSIG record included, is
   FORMERR. Each fault of shape is FORMERR with no Extended DNS Error.
3. The zone and the client, by the rule of the update path (`pipeline::update::zone_verdict`): a
   client learns that a zone exists only where the zone allows it. In this order:
   1. `Zones::turned_off_at(name)` and the stub zones. A zone turned off at the name, a stub zone at
      the name, or a stub zone that covers the name, reads as a name outside every zone. The stub
      check comes before `covering_in`, because a stub sits at a cut of a primary, and
      `covering_in` finds that primary.
   2. `Zones::at_apex(name)`: an operator's zone that answers at the name.
   3. `Zones::covering_in(name, Origin::Operator)`: an operator's zone that covers a name below its
      apex.
4. The state of the zone, for a client that the zone allows.
5. The descendants of the zone, for a client that the zone allows.
6. The limits. Each transfer query on plain TCP records one start right after the check of the
   transport, a FORMERR and a refusal included. The limit of the starts is enforced here, after
   the descendants and before an IXFR is found current, so a code decided before it wins, and a
   stranger never meets it (AP-001). The places, the octets, the versions and the budget follow.

The codes:

| Case                                                                        | Code     | Extended DNS Error          |
| --------------------------------------------------------------------------- | -------- | --------------------------- |
| UDP                                                                         | REFUSED  | none                        |
| DNS over TLS, DNS over HTTPS, DNS over QUIC                                 | REFUSED  | 18, Prohibited              |
| A fault of shape: a record in the answer or authority section of AXFR, a bad IXFR authority, an additional record that is not one OPT | FORMERR | none |
| A name outside every zone of the operator, a zone turned off, a stub zone, a zone that this build serves itself | REFUSED | 18 |
| The apex of a zone, from a client that no rule allows, or outside its `query_from` | REFUSED | 18                     |
| A name below the apex of a zone, from a client that the zone does not allow | REFUSED  | 18                          |
| A name below the apex of a zone, from a client that the zone allows         | NOTAUTH  | 20, Not Authoritative       |
| The apex of a stopped zone, a zone that the witness stops included, from a client that the zone allows | SERVFAIL | none |
| The apex of a zone that holds an ANAME, from a client that it allows        | REFUSED  | 18, with a text             |
| The apex of a zone with a descendant whose `query_from` refuses the client | REFUSED  | 18, with a text             |
| Past a limit                                                                | SERVFAIL | none                        |
| An AXFR query that passes, or an IXFR that needs the whole zone             | NOERROR  | A transfer                  |
| An IXFR whose serial is equal to the serial of the zone, or ahead of it     | NOERROR  | One message with the SOA    |

An Extended DNS Error goes out only where the query carries an OPT record, as everywhere else. The
text of the ANAME refusal is "the zone holds an ANAME, which no transfer carries". The text of the
refusal for a descendant is "a zone below this zone does not answer this client". Each error is one
message with a copy of the question (RFC 5936 section 2.2). No refusal closes the connection.

The refusal of a parent for a descendant tells a client that a zone below it exists. Only a
client that a rule of the parent allows gets that text. The query path tells it the same, with
REFUSED for each name of the descendant.

Notes on the states of a zone:

- A frozen zone transfers as it answers: its freeze holds back its writers, not its readers
  (`09-authoritative-zones/06-freeze-thaw.md`).
- A zone turned off answers no name, so for a transfer it is no zone. The update path reads it the
  same way.
- A stopped zone answers SERVFAIL for every name, a transfer included. The serial witness stops a
  zone for six reasons (`01-serial-witness.md`), and each is a stopped zone for this rule:
  - a move that waits for its `SerialMove`
  - the bound of half the serial space
  - a fence after a restore onto a new machine
  - a lost history
  - an uncertain freeze
  - a move that cannot be made
- A stub zone holds the servers of a zone and none of its records. The zones that this build serves
  itself, such as the private reverse zones, are not zones of the operator. Neither transfers.
- A zone with an ANAME stays refused (ADR-068). A transfer gives a secondary the ANAME, which it
  cannot read, or a flattened set that changes without a new serial.

The client check is `Policy::may_transfer(zone, requester)`, beside `Policy::may_ask`. It reads the
rules of the zone, its `query_from`, and the `query_from` of each zone that
`Zones::descendants` gives for it. `descendants(zone)` gives each operator's zone that answers,
whose apex is strictly below the apex of `zone`, in the order of the set (ADR-303). It walks the
zones of the set, at most 200, and not the cuts of `zone`.

The address of the requester is `QueryContext::client_ip`: `Requester::new(context.client_ip())`,
which reads it canonical. A trusted PROXY header names it, so the peer of the connection is
never the requester where a relay stands in front.

### IXFR in this feature (decided on 2026-10-28)

The serial of the client is C, in the SOA of the authority section of the query. The serial of the
zone is Z.

- C equals Z, or C is ahead of Z (`dns_proto::is_ahead(C, Z)`): one message with the SOA of the
  zone. The answer is `Streamed::Once`, with no `TransferKind`, because it is no transfer. It takes
  no place of a transfer, so a poll at a server whose places are full still gets its SOA. It spends
  a start as every transfer query does, so it can get the SERVFAIL of the starts, or of `keys`
  where the table of counts is full. An earlier plan named a kind `IxfrCurrent` for it, and said
  that such a poll never meets a limit. Review R-APA-004 found both untrue of the code.
- Every other case, a distance of exactly 2^31 included: the whole zone in the form of AXFR, with
  the question type IXFR. The kind is `IxfrWhole`.

At a distance of exactly 2^31, neither serial is ahead. The client then gets the whole zone, so it
never keeps a copy that is not the one this server serves.

### Rate limits of a transfer

The query rate limit of the pipeline counts only clients inside the recursion list
(`DnsService::limited`). An authoritative server answers clients outside that list, and a rule open
to many networks lets a few addresses take every place of a transfer. So a transfer has limits of
its own, apart from recursion:

- **Starts.** A client address starts at most 6 transfers a minute, and its prefix at most 12. The
  prefix is the `/24` of IPv4 or the `/56` of IPv6, as `pipeline::rate` counts prefixes. Every AXFR
  and IXFR query on TCP counts, a refusal included, so a probe of names costs its budget too.
- **Octets.** A client address takes at most 1 GiB of transfer messages an hour. A transfer starts
  only where what is left of the hour holds one message of the largest size, 65,535 octets, so an
  admitted transfer that runs alone for its address can give its first message (review R-APA-003).
  Two transfers of one address admitted at that edge share what is left, and the second can stop
  at its first message (review R-AP2-001).
- **Places.** 10 transfers at once on the server, and 2 at once for one address or for one prefix.

A query past a limit gets SERVFAIL. The counters live in `DnsService`, beside `rates`, and not in
the `Policy`, so a revision does not reset them. An IXFR answered with the SOA alone takes no
place, and counts against the starts.

The counts sit in one table, keyed by `Address(IpAddr)` and by `Prefix(IpAddr)`, so an address that
is the first address of its own prefix keeps two counts. The table holds 4,096 keys at most. A full
table drops each count that holds no place, whose minute is over and whose hour holds no octets.
A prefix holds no octets, so it stays while a count of an address under it stays, and a client
that the table counts keeps both of its counts (review R-APA-002). Where it is still full, a start
goes unrecorded, and an allowed client with no count gets the SERVFAIL of a limit, `keys`
(ADR-306). A start records the address and the prefix together or not at all, so a start that the
table had no room for never counts against a later minute of its client (review R-AP-001).

### The snapshot

A transfer reads one version of the zone, whatever changes during it.

The zones of a revision are `Arc<Zone>` values that nobody changes in place. An update, a change of
records, a checkpoint and a generation each publish a new set. So the decision takes the `Arc<Zone>`
that answers at that moment, and the `Transfer` keeps it to the end. A change during the transfer
publishes another zone, and the transfer goes on with the one it holds. The serial of its SOA names
the records it sends, and the witness holds that one serial to one content.

The decision reads the rules and `query_from` once, from the policy that admits the query. A
revision during the transfer does not cut it, because the client was allowed to read this version
at the start. A withdrawn trust in the PROXY relay that named the address does cut it ("The stream
on TCP").

A `Transfer` holds the `Arc<Zone>` and nothing of the `Policy`. An `Arc<Policy>` holds a whole
revision with its blocklists, and a transfer of 10 minutes must not keep that in memory.

### The retained memory

A transfer that holds a zone after the live set replaces it keeps that version in memory until the
transfer ends. Ten transfers admitted across ten updates can each hold another version of one large
zone. A zone of 100,000 records can also hold up to 300,000 names with their maps, so a count of
records alone is too low.

`Zone::footprint(&self) -> usize` is a conservative charge of the octets of one logical version,
by its structure. It counts every heap field of the zone at its real capacity: the records, the
names and their maps, the cuts, the glue, the DNAME copies, the ANAMEs, the records turned off,
the times, the warnings, the policy, the overrides, the reason of a stop, and the block of the
`Arc`. A record counts by `Record::heap_bound`, which walks its nested parts, the ids of an SVCB
record and the items of an APL record included. Each block is rounded the way an allocator rounds
it (`dns_proto::heap_block`), and each hash table counts its buckets. A measure in a fresh child
process holds the charge to resident memory: the slope over several versions held at once, less
1 MiB, never passes `footprint`. `docs/99-reference/benchmarks.md` records the measure and the
ratio of the charge to it. The charge is no marginal cost. A zone that `Zones::with_frozen` copies
shares its glue with the one before, and each version is still charged whole.

The decision reads its cheap limits first: the starts, the places, and `Arc::ptr_eq` against the
versions held. It calls `footprint` only where a version that no transfer holds yet would be
retained, once, and keeps the number with the version it holds. The decision then admits a
transfer only where both hold:

- The versions of the zone that running transfers hold, each once and this one included, are at
  most 2. Each of them is retained once the live set moves past it. So where the live version is
  held, its turn is reserved, and a live version that no transfer holds takes no room. A query
  that took a version just before a reload published the next one is admitted beside one held
  version (review R-AP-002).
- The footprints of every version that running transfers hold, live or not, this one included,
  summed over all zones, stay under `RETAINED_BUDGET`, 256 MiB.

The budget reserves each version that a transfer holds, the live one included, from its first
holder to its last (ADR-306, AP-003). A live version turns retained at the next reload, and a reload
cannot be refused, so a sum of the retained versions alone could pass 256 MiB with no check. The sum
of the reservations changes only at an admission, which checks it, and at a drop, so it holds at
every moment. The cost: two large live zones held at once can fill the budget, and a zone whose
footprint alone passes it never transfers. A transfer past either bound gets SERVFAIL, as at a
limit. The check compares versions with `Arc::ptr_eq`. The last transfer that holds a version takes
it out of the sum as it drops.

### The order of the records

`Zone::transfer_order(&self) -> impl Iterator<Item = &Record<'static>>` gives:

1. The SOA record of the apex.
2. Every other record that `Zone::holds` gives: the records of each name, the NS and DS sets of each
   cut, and the glue. Each record comes once.
3. The SOA record again.

It leaves out what the zone does not serve: a record turned off with `;off` (ADR-069), and an ANAME.
The time of aging of a record is no part of a record on the wire.

The records of one name come together, because `Zone::holds` walks the map of names. That keeps
each record set inside one message where it fits. No sort runs, because the RFC asks for no order,
and a sort of 100,000 records costs a worker thread time between two messages.

A zone of this server never holds a name that a cut or a DNAME hides: the reader of a zone refuses
data below a cut and below a DNAME (`ZoneError::BelowCut`). So the rule of RFC 5936 section 3.5
holds with nothing to send.

### The messages (`dns_proto::transfer::Pack`)

`Pack` gives the messages of one transfer, one at a time, from an iterator of records. It takes
the ID, the question and the RD bit of the query, the OPT record of the query, and the payload size
of the server, once. It knows which message is the first, so no caller can put the question or the
OPT record in a later one. A message takes records until the next record does not fit.

ADR-192 Decision 1 names `Pack` "the writer of one message". The iterator refines that: each step
writes one message, whole, and the iterator holds which message is the first. It writes nothing
that the decision does not name, so no ADR changes.

- The header is the table of the spec: QR 1, AA 1, TC 0, RD copied, RA 0, AD 0, CD 0, RCODE 0.
- The question goes in the first message alone, as the query wrote it.
- The OPT record goes in the first message alone, where the query carried one. It has version 0,
  the payload size of the server, the DO bit of the query (RFC 3225 section 3), and no option.
- Each message has its own table of compression. The table of `dns-proto` already compares labels
  octet by octet (`compress::matches_at`), so `Www.example.com` never points at `www.example.com`.
  That is the rule of RFC 5936 section 3.4, and a test holds it. The data of a type that RFC 1035
  does not define is never compressed (`rdata.rs`), which is RFC 3597 section 4.
- A message aims at 16,000 octets. A pointer can name an offset up to 16,383, so every name of a
  message within the aim stays inside the reach of a pointer. A record alone past the aim can put
  a name past offset 16,383, and the table records no target there, so a later name of that
  message writes it in full. The table records 256 suffixes, each in its exact case, and a later
  name reuses the longest one it shares. A name that shares none is written in full. 16,000 octets hold some 300 to 600 records, which makes the overhead of a message small.
- `Pack` keeps room at the end for the additional section: the OPT record in the first message now,
  and a TSIG record from `05-tsig.md`.
- A record that does not fit the aim goes alone in a message of up to 65,535 octets.
- `Pack` writes a record only where its length with every name in full, `Record::wire_len`, fits
  under 65,535 with what the message holds. So no write runs past a message, and a payload of any
  size costs no copy. A record that does not fit alone that way is the error `Oversized`, whose
  `len` is the octets of a message that holds it alone with every name in full: the header, the
  question and the OPT record where it is the first message, and the record. After it, `Pack` gives
  no more messages. The transfer then ends with SERVFAIL, and the log names the owner and the type.
  The warning of the revision names such a record before any transfer. A record that fits only by
  a pointer from its owner to the question of the first message counts as `Oversized` too. That
  band is less than 254 octets at the edge of 65,535, and the first record of a transfer is the SOA.

`Pack` touches no name of the zone. It writes what the iterator gives, and the order and the content
are `zone`'s.

### The stream on TCP (ADR-193)

`DnsService::handle` writes one message and returns a `Response`. A transfer is many messages, so a
stream transport calls `DnsService::handle_stream` instead:

```rust
pub enum Streamed {
    /// One message, or none, exactly as `handle` answers.
    Once(Response),
    /// A transfer. The transport writes each message that it gives, in order.
    Transfer(Transfer),
}
```

`handle` stays the entry point of UDP, DNS over HTTPS and DNS over QUIC. Its return type cannot
carry a transfer, so no transport matches a case it never gets. Both entry points run the same code,
and `handle` asks it for no transfer.

`pipeline::Transfer` owns what the stream needs:

- the `Arc<Zone>`
- the ID, the question and the RD bit of the query, and the DO bit of its OPT record, where it
  carried one
- the permits of the places, and the octet counter of its client
- the deadline, and the gate of its connection
- the kind: `Axfr` or `IxfrWhole`

`Transfer::messages(&self)` gives each message as whole wire bytes, from `Pack` over
`Zone::transfer_order`. It charges each message to the octets of the hour of the client before it
gives it, under the lock of the counts, so two transfers of one client share the bound. A message
that does not fit gives `Stop::Octets` and is not charged, and a record that fits no message gives
`Stop::Oversized`. A stop is the last item (ADR-306, AP-004). The terminator is not charged, so
every stream can end. `Transfer::end(self, Ended)` writes the line of the end and the outcome, and a
transfer dropped with no word ended as `peer-closed`. The iterator borrows the transfer, and the transfer lives in the task of the
query, so nothing refers to itself. `Transfer::terminator(&self, rcode)` gives the one error message
that ends a transfer early, with a copy of the question.

The TCP loop, `server::tcp::serve_connection`, changes in four parts.

**The queue.** Each item of the answer channel carries the transfer that it belongs to, or none for
an ordinary answer. One transfer holds at most 8 items in the channel, so the other queries of the
connection keep their place.

1. The query reserves its slot before its body is read, as today. The task of the query sends the
   first message of the transfer in that slot.
2. For each later message, the task reserves a slot under the deadline of the transfer, with
   `timeout_at(deadline, reserve)`. The wait for a slot counts against the 10 minutes.
3. Each item of a transfer carries the cancel token of that transfer: the state of its line, which
   the task and the writer share. The writer skips an item of a line that was cancelled, and never
   writes half of an item. It takes the last message of a transfer by a compare and swap on the
   line, so a transfer cannot be cancelled once the write of its closing SOA began, and is
   cancelled whole where that write did not begin. The take and every cancel are each one compare
   and swap away from the live state, so whichever comes first decides. A take that wins writes
   the message whole, and the cancel that loses lets it. A cancel that wins, at the deadline or a
   drain, makes the writer skip the message, and the task queues the terminator. A drain cancels
   the line of each transfer of its connection at once, by that compare and swap. A writer that
   meets the last message past the deadline, or with a gate that drains before the drain ran,
   cancels the line itself, the same way. The cancel keeps its reason in the line, so the first
   reason is the one logged (reviews AS-002 and R-AS2-001).
4. The writer writes each item under the write timeout of 10 seconds, as today. A peer that stops
   reading misses it, and the connection closes.
5. Other queries on the connection are answered between the messages of a transfer. Their answers
   carry their own IDs, which the client matches (RFC 5936 section 4.1.2).

**The end of a transfer.** Every end path either queues its terminator or closes the connection:

- The last message has left the writer: the transfer ends as sent, and gives its places back. The
  last item carries a one-shot that the writer tells after the write. Until the writer takes that
  item, it can wait behind other answers, and the deadline and a drain still cut the transfer. Once the writer
  took it, the write ends it, under the write wait of the connection (`tcp_write_timeout_seconds`,
  10 seconds by default): sent, or cut where the write fails. So a
  transfer that counts as sent reached the peer whole.
- The deadline passes, or `Stop::Oversized` or `Stop::Octets` stops it: the task fires its token, so the writer drops the
  messages that it still queues. Then the task queues the SERVFAIL terminator: in the slot of the
  query where no message spent it, else in a slot that frees within the write wait of the
  connection. Where none
  frees in that time, it closes the connection: it closes the gate and wakes the reader, so the
  connection drops at the hard bound of the drain. So a client never waits on an ID that nothing
  ends. The deadline has a check of its own before each message, because a wait for a slot that is
  ready at once never sees it.
- The gate drains: before each message, the task reads the gate. On a drain it ends as at the
  deadline, with the terminator or a close, inside the bound of the drain.
- The connection closes, or a write fails: every transfer of the connection is cancelled.

A transfer that drops gives back its places and its counter, on every path.

**The gate.** A revision can withdraw a trust that the queries of a connection rested on. The gate
of the connection then bounds how long its admitted queries run
(`08-encrypted-transports/07-proxy-protocol.md`). A transfer is admitted once, as a query, by the
admission at the top of `handle_stream`. It takes no second admission. So it never enters the
`latest` deadline of the gate, and the bound of a drain stays as that file states it. A gate that is
draining before the decision answers `Response::Close`, as it does for any query. A drain that
starts during the transfer ends it at the next message, as above.

Who closes the gate during a transfer: a transfer can run for minutes with no query on its
connection, so no admission would see a revision that withdraws the trust in its relay. A watcher
of the connection, a task of its own, runs the check that the reader runs before each read every
`TRUST_CHECK`, 1 second, while a transfer of the connection streams. It reads the count of the
transfers, not the state of the reader, so it holds wherever the reader waits: for a length, for a
slot, inside a body, or after a half-close, a transfer that counted itself after the end of file
included (review AS-001). On a mismatch it closes the gate, sets the drain notice and wakes the
reader, so the connection drains. The wait of the reader for a slot ends at that wake too. A
withdrawn relay ends a transfer within about a second, plus the write in flight and the
terminator.

The connection holds a drain notice beside its gate, a `tokio::sync::watch` value that keeps
`true` once set, with no receiver needed (`send_replace`, review AS-003). The drain path sets it,
whatever closed the gate. A transfer reads the gate and the notice before each message, and waits
on the notice beside each wait for a place or a slot, and beside the wait for its last message. So
a transfer whose queue is full ends at once, rather than when a place frees, and a last message
that waits behind other answers is cut at a drain as at the deadline (review AS-002). The drain
also cancels the line of each transfer of the connection at once, by the compare and swap that
the take of a last message makes, so a writer that has not taken a last message yet never sends
it after the drain.

The reason of each cut comes from where the end began. The transfer names its own: `time-limit`,
`oversized`, `octets`, and `drain` where it saw the gate or the notice. An end that the transfer
does not see takes the reason of the connection, the first word of these:

| Where the end began                                                           | Reason                 |
| ----------------------------------------------------------------------------- | ---------------------- |
| The write timeout of the writer                                               | `peer-stopped-reading` |
| A write that fails, a read that fails, an end of file inside a message        | `peer-closed`          |
| A closed gate: a claim no longer trusted, a client over its rate limit, the check before a read, the drain path | `drain` |
| No word: a retired listener, the end of the process                           | `peer-closed`          |

**The idle timer and the end of file.** The reader loop becomes a small state machine:

- One read of the two-octet length runs as one pinned future, across every tick of the idle timer.
  A prefix that arrives in two parts across a tick is never lost, and the framing never slips.
- The idle timer is a separate sleep. The connection keeps a count of its transfers in flight, and a
  change of the count wakes the loop. The count is a `tokio::sync::watch` value: a count with a
  notice. The loop waits on the read,
  the sleep and that notice together. While the count is above zero, the sleep is off. When the
  count falls to zero, the sleep starts again from that moment. The timer still starts anew at
  each read, as before, and an ordinary query in flight does not stop it.
- A clean end of file from the peer, a TCP half-close, drains every admitted answer: each transfer
  to its end within its deadline, and each ordinary query within its own. No new query is read. The
  gate stays open, because a query read just before the end of file may not have reached its
  admission yet. The connection then closes as today. The wait has a hard bound too, so a task
  that never ends cannot hold the connection: `HALF_CLOSED`, 10 minutes, after the end of file, or
  the latest deadline of a transfer of the connection where that is later, plus the write wait of
  the connection.
  At the bound the loop cancels what is left. The same absolute bound holds the writer, which
  then sends what is queued, and the close, so no queued message gets a write timeout of its own
  past it. A drain of the gate during a half-close keeps that bound where it comes first, so a
  query admitted with a later deadline does not extend it.
- A reset of the connection, or a write that fails, cancels every query and every transfer of the
  connection at once. A write that fails now wakes the reader, so a peer that went away is seen at
  the first write rather than at the next read.
- An end of file after the first octet of a length, or inside a body, is a broken message, and
  cancels as before. So does the end of a TLS stream without its `close_notify`, which rustls
  reports as an error. Only an end of file between two messages is a half-close.

The rule of the end of file holds for ordinary queries too: before the task of the queue, an end of
file cancelled them. A client that sends a query and then closes its half still waits for the
answer. So the drain is the better answer for both kinds. It landed with the reader of a
connection, for every profile of the loop, `Transfers::Refused` included (review R-B13A-2). "RFC conformance" marks the reading of RFC 5936 section 4.1.2 that it
takes.

DNS over TLS runs the same loop. The pipeline refuses a transfer there, so the loop never
meets one until `06-xfr-over-tls-quic.md` opens it. Its connections take `Transfers::Refused`, and
that file turns the gate.

**The switch that keeps transfers closed (decided on 2026-11-01).** The rules of a zone reach the
pipeline from `zone.toml` already (`config::zones::overrides_of`), and `Policy::may_transfer` reads
them before `Settings::zone_transfer`. So the TCP loop would answer a transfer as soon as it called
`handle_stream`, before the serial witness lands. The queue and the life of a transfer land before
the witness, so the profile of a connection names which entry point it calls: `Transfers::Refused`
calls `handle`, and `Transfers::Streamed` calls `handle_stream`. The profile chooses nothing else:
both run the same loop, with the queue, the idle timer and the drain at a half-close of every
admitted query. Until the task that opens transfers, `serve_bound` and the profile of DNS over TLS
gave `Refused`, and the tests of the stream built a profile with `Streamed`. So no transfer
answered, and no line of the log or metric of a transfer moved, before that task. The maintainer
chose it on 2026-11-01. That task gave the connections of `serve_bound` the profile `plain()`,
which is `Streamed`. DNS over TLS keeps `Refused` until `06-xfr-over-tls-quic.md`.

### Limits and timeouts (decided on 2026-10-28)

| Constant                   | Value                        | Crate       | Why                                                        |
| -------------------------- | ---------------------------- | ----------- | ---------------------------------------------------------- |
| `MAX_TRANSFERS`            | 10                           | `pipeline`  | The default of BIND for the transfers out of a server      |
| `MAX_TRANSFERS_PER_CLIENT` | 2, for an address and for a prefix | `pipeline` | Nobody takes every place                          |
| `TRANSFER_STARTS`          | 6 a minute, 12 for a prefix  | `pipeline`  | A secondary polls far less often                           |
| `TRANSFER_OCTETS`          | 1 GiB an hour                | `pipeline`  | About 100 transfers of the largest zone                    |
| `RETAINED_VERSIONS`        | 2 of one zone                | `pipeline`  | Versions that transfers hold after the live set moved on   |
| `RETAINED_BUDGET`          | 256 MiB                      | `pipeline`  | The memory of those versions, by `Zone::footprint`          |
| `TRANSFER_TIME`            | 10 min                       | `pipeline`  | A zone of 100,000 records is about 10 MB, about 80 s at 1 Mbit/s |
| `tcp_write_timeout_seconds` | 10 s by default             | `node.toml` | The write wait of the connection, the bound of one message to the peer (`11-console-parity/06-transport-settings.md`) |
| `HALF_CLOSED`              | 10 min                       | `server`    | The hard bound of the drain at a half-close, beside the deadline of each transfer |
| `TRANSFER_MESSAGE`         | 16,000                       | `dns-proto` | Every name of a message within the aim stays inside the reach of a pointer |
| `QUEUED_PER_TRANSFER`      | 8                            | `server`    | About 128 KB of one transfer waits in the channel at most  |
| `TRUST_CHECK`              | 1 s                          | `server`    | How soon a withdrawn relay ends a transfer that no query follows |
| `TRANSFER_KEYS`            | 4,096                        | `pipeline`  | The counts of addresses and prefixes, a bound on a flood (ADR-306) |

The limits are constants, and no key of a file sets them. Feature 06 of phase 11 makes the TCP
timeouts keys of a file, and these can join them then.

A transfer also holds one of the 1,000 TCP connections of the server (`MAX_CONNECTIONS`), and
counts against the connection cap of its client. So it needs no new descriptor.

### The reader (`dns_proto::transfer::Reader`)

The reader takes the messages of one answer in order, and gives the records once the answer is
whole. It is a value that the caller moves through its states, so a reader that finished or failed
cannot read again. A client cannot know the form of an IXFR answer before it reads it. So the mode
of an IXFR names the serial of the client, and the reader finds the form in the answer (ADR-196):

```rust
pub enum Mode {
    /// An AXFR: SOA, records, the same SOA.
    Axfr,
    /// An IXFR from `serial`. `datagram` is true where the answer came over UDP, in one message.
    Ixfr { serial: u32, datagram: bool },
}

pub enum Step {
    /// The answer goes on. Read the next message with this reader.
    More(Reader),
    /// The answer is whole.
    Done(Transferred),
}

pub enum Transferred {
    /// The whole zone: an AXFR, or an IXFR in the form of AXFR.
    Whole { soa: Record<'static>, records: Vec<Record<'static>> },
    /// The server holds the serial of the client, or an older one.
    Current { soa: Record<'static> },
    /// RFC 1995 section 2: an answer over UDP that did not fit. Ask again over TCP.
    OverTcp { soa: Record<'static> },
    /// The changes since the serial of the client, oldest first (`03-ixfr.md`).
    Incremental { soa: Record<'static>, differences: Vec<Difference> },
}

impl Reader {
    pub fn new(id: u16, apex: Name<'static>, mode: Mode, limits: Limits) -> Self;
    pub fn read(self, message: &[u8]) -> Result<Step, TransferError>;
    /// The end of the stream, where the transport has no more messages. A reader that still waits
    /// gives `Unfinished`.
    pub fn finish(self) -> TransferError;
}
```

`Transferred::Whole` holds the SOA record and every other record, with no duplicate and without the
closing SOA. `Current` and `OverTcp` hold the SOA alone. `Incremental` holds the differences, and
`03-ixfr.md` designs it.

`Limits` holds the most records, the most messages and the most octets that the caller takes. The
octets count each whole message as it arrives, not only its records. The records count both SOA
records, so `09-secondary-zone-types.md` passes `zone::MAX_RECORDS` plus one, and the bounds of
messages and octets that it decides. The memory of a reader follows both the records and the
octets: a pointer of two octets on the wire reads as a name of up to 255.

In the mode `Ixfr`, the form comes from the first records of the answer. Z is the serial of its
first SOA, and C the serial of the mode. The first row that matches decides:

| The answer, after its first SOA                                      | Form                                    |
| -------------------------------------------------------------------- | --------------------------------------- |
| Nothing, and Z equals C or C is ahead of Z                           | `Current`                               |
| Nothing, Z is ahead of C or 2^31 away, over UDP                      | `OverTcp`                               |
| Nothing in the first message, Z is ahead of C or 2^31 away, over TCP | The answer goes on, in the next message |
| The same SOA as the first record, in full                            | `Whole`: a zone of one SOA              |
| An SOA of the apex with the serial C, and Z is ahead of C            | `Incremental` (`03-ixfr.md`)            |
| An SOA of the apex with the serial C, and Z is not ahead of C        | `SerialOrder`                           |
| Another SOA of the apex                                              | `Sequence`                              |
| A record that is not an SOA of the apex                              | `Whole`, with the checks below, whatever Z and C are |

An SOA below the apex is `SoaMismatch` before any row, by the check of its shape. "In full" means
the same class, TTL and data octet for octet, every name of the data in its case, because `Record ==`
folds the case of names. The owner is the apex, in any case (`03-ixfr.md`).

`is_ahead` moved from `zone` to `dns-proto` with the reader, because the reader compares serials.
`zone::is_ahead` is a re-export of `dns_proto::is_ahead`, so `zone` and `dns-proto` read one rule
of RFC 1982. `state` keeps a private copy in `witness.rs`, which its own task line replaces.

The checks, each a variant of `TransferError`, run in this order for each message. The first that
fails ends the answer.

| Order | Check                                                                                   | Error           |
| ----- | --------------------------------------------------------------------------------------- | --------------- |
| 1     | The messages and the octets received stay inside the limits, before the message is read | `TooLarge`      |
| 2     | The message is at most 65,535 octets, and reads as a DNS message                        | `Malformed`     |
| 3     | QR is 1, OPCODE is 0                                                                    | `NotAnAnswer`   |
| 4     | The ID is the ID of the query                                                           | `WrongId`       |
| 5     | RCODE is NOERROR. Else the answer ends with that code                                   | `Rcode(Rcode)`  |
| 6     | In the mode `Ixfr` over UDP, TC is 0. Else the caller asks again over TCP. Over TCP, TC means nothing | `Truncated` |
| 7     | The first message holds one question: the apex in any case, class IN, and the type of the mode. A later one holds none or that one | `Question` |
| 8     | The authority section is empty                                                          | `Authority`     |
| 9     | The first message holds a record: else `FirstNotSoa`. A later one holds a record in its answer section | `Empty` |
| 10    | For each answer record in order: no record follows the end in its message               | `AfterEnd`      |
| 11    | The first record is the SOA of the apex, of class IN                                    | `FirstNotSoa`   |
| 12    | Each other record has class IN                                                          | `Class`         |
| 13    | Each other owner is the apex or a name below it                                         | `OutOfZone`     |
| 14    | Each other record has a type that holds data: not 0, 65535, OPT, or 128 to 255 (RFC 6895 section 3.1) | `NotData` |
| 15    | An SOA record is at the apex                                                            | `SoaMismatch`   |
| 16    | The records received stay inside the limit, each one counted as it passes 10 to 15      | `TooLarge`      |
| 17    | In the mode `Ixfr`, the answer takes one form of the table above. In the incremental form, each difference ends ahead of where it starts and not past Z, and the next one starts with an SOA equal in full to the newer SOA before it (`03-ixfr.md`) | `Sequence`, `SerialOrder` |
| 18    | The SOA of the apex that ends the answer equals the first in full: class, TTL and data octet for octet, every name of the data in its case, and the owner in any case. In the incremental form, so does the newer SOA of the difference at Z, and the SOA after its added records ends the answer | `SoaMismatch` |
| 19    | Over UDP, the one message holds the whole answer                                        | `Unfinished`    |
| 20    | The stream does not end before the answer is whole: `finish`                            | `Unfinished`    |

The types 251 to 255 (IXFR, AXFR, MAILB, MAILA and ANY) never reach row 14: the reader of a
message refuses a question type as a record, so they fail at row 2. TSIG (250) and the rest of 128
to 255 reach it.

Each count of the limits uses checked arithmetic, so a limit near the largest `usize` cannot wrap.
The limits count what arrives, duplicates included. A primary that sends one record without end
reaches the limit of records, and the reader stops. A primary that sends empty messages without end
gets `Empty` at the first one, and the limits of messages and octets bound the rest.

A message ends with the record that ends the answer: a record after the closing SOA in the same
message is `AfterEnd`. A message after the end is no message of the reader, which `Done` consumed.
On a connection that carries other queries, the transport hands the reader only the messages of
its ID, and a message of that ID after the end is the transport's to refuse.

What the reader leaves alone:

- The AA bit, and the TC bit over TCP. A client does not read them (RFC 5936 sections 2 and
  2.2.1). Over UDP, TC set means the answer did not fit, so the reader gives `Truncated` and the
  caller asks again over TCP.
- The additional section: an OPT record, and any record that a later feature reads. `05-tsig.md`
  checks a TSIG record there.
- A duplicate record, which it drops. Two records are one where their owner, type, class and data
  match in canonical form (RFC 4034 section 6.2), so a name in another case is the same record.
  The TTL is no part of what a record is (RFC 2181 section 5): the first copy stays, in its case
  and its place, with the lowest TTL of its copies. That holds for copies of one record alone. The
  records of one set with other data keep each their own TTL, and the one TTL of a set (RFC 2181
  section 5.2) waits for `09-secondary-zone-types.md`, which compiles the records into a zone.
- A record set split across messages, which is legal.

A record outside the zone fails the whole transfer. The RFC says nothing about one, and BIND drops
it with a warning. A failed transfer leaves the copy that the secondary serves. So the strict choice
costs a retry. The lenient one costs a secondary that serves less than its primary, with no word.

The reader holds no zone rule. A name that a cut hides, a CNAME beside other data, or a cut without
glue all pass it. `09-secondary-zone-types.md` compiles the records into a zone and decides what
such a zone does there.

### What an operator sees

**The setting.** `[[transfer.allow]]`, with its key `from`, in two places:
`[[zones.transfer.allow]]` in `server.toml`, and `[[transfer.allow]]` in `zone.toml` of a primary.
There is no rule by default. Both files are configuration that every node of a cluster shares. No
setting of `node.toml` changes.

**Refusals.** The table of "The decision in the pipeline". A secondary logs the code it got. `dig
axfr @server example.com` prints it, with the Extended DNS Error where dig sent an OPT record.

**Log lines.**

| Level | Message                                     | Fields                                                     |
| ----- | ------------------------------------------- | ---------------------------------------------------------- |
| info  | `sent a zone transfer`                      | zone, apex, serial, client, kind, records, messages, octets, seconds |
| info  | `cut a zone transfer`                       | zone, serial, client, reason, records sent so far          |
| warn  | `a record is too large for a zone transfer` | zone, owner, type, length                                  |
| debug | `refused a zone transfer`                   | name, client, reason                                       |
| debug | `refused a zone transfer at a limit`        | zone, client, limit                                        |

The reason of a cut is one of `peer-closed`, `peer-stopped-reading`, `time-limit`, `drain`,
`oversized` and `octets`. `peer-closed` also covers a connection that this server closed with no
word, at a retired listener or at the end of the process. The table of "The gate" says which end
gives which reason. The `records` of a cut, the octets of the hour and `dns_transfer_bytes_total`
count each message as the stream gives it, so a cut counts up to 10 messages that it skipped:
the queued 8, the one that waits for a place, and the one packed ahead. A refusal is a debug line, because a stranger can send one per packet. Its counter
carries the volume. The warnings of the check of a revision are the five of "The warnings of a
revision".

**Metrics.** `manual/observability.md` lists them.

| Metric                      | Type    | Labels            | Counts                                                      |
| --------------------------- | ------- | ----------------- | ----------------------------------------------------------- |
| `dns_transfers_total`       | counter | `kind`, `outcome` | Each transfer that started, by `axfr` or `ixfr`, and by `sent`, `cut`, `busy` or `failed` |
| `dns_transfers_in_flight`   | gauge   | none              | The transfers that stream now                               |
| `dns_transfer_bytes_total`  | counter | none              | The octets of every message of every transfer               |
| `dns_refused_total`         | counter | `reason`          | Gains the reason `transfer`, for REFUSED and NOTAUTH answers to a transfer |

**Query log.** One row per transfer query, as for any query: `qtype` 252 or 251, and the code of the
first message. A refusal is a row with its code. `handle_stream` writes the row as it returns,
before the stream ends. So the row holds no end of the stream. The log line and the metrics hold
it. `manual/query-log.md` says so.

**API.** `GET /api/server` answers `zones.transfer.allow`, and `null` for `zones.transfer` where
there is no rule. The schema of the read holds it, from the types of `config::raw`, so
`manual/api.md` is generated again and nothing is written by hand. No route is new.

`PATCH /api/server` takes `zones.transfer.allow`, and `PATCH /api/zones/{id}` takes
`transfer.allow`, each as a list of objects that the writer of blocks (ADR-092) writes as
`[[...]]` blocks. `config::rules::arrays_of` names both lists, and the blocks go after every key of
`[zones]`, at the end of the file where the file holds none. `config::rules::array_named` and
`config::rules::array_inside` read the name of a list, and of the table that holds it, as a TOML
key path. The applier reads a key the same way, so `'transfer'.allow` is the list too (review
ZRP-P-003). The table by its own name, `zones.transfer` or `transfer`, is refused with 400 whatever
its value, with a message that names the list. Without that refusal, `null` of the table reaches
the applier as the unset of a table. The applier refuses it with no word of the list (Q1 of the
plan pass). The body schema of `PATCH /api/server` holds `zones.transfer.allow`, with at most 16
rules.

The rules of a zone say three things: rules of its own, a `[transfer]` table with no rule, which
closes the zone, and no `[transfer]` table, which gives it the rules of `[zones]`. A `PATCH` says
them with a list of rules, an empty list and `null` (ADR-310, decided on 2026-11-01):

| The file holds              | A list of rules  | `[]`                       | `null`                     |
| --------------------------- | ---------------- | -------------------------- | -------------------------- |
| No `[transfer]`             | The blocks       | `[transfer]`, closed       | No change                  |
| `[transfer]` alone          | The blocks, at the end of the file | No change | The table goes          |
| `[transfer]`, `allow = []`  | The line goes, and the blocks go at the end of the file | No change | The table goes |
| Blocks                      | The blocks, by place | `[transfer]` where the first block stood, closed | The blocks and any `[transfer]` header go |
| An inline table or an inline list of rules | Refused: send the whole file | Refused | Refused |
| A stub zone, with no `[transfer]` | Refused by the check: a key of a primary | Refused by the check: a key of a primary | No change |

Where the file holds no block, new blocks go at the end of the file, below any table that follows
`[transfer]`. A stub zone takes no rules: an empty list writes `[transfer]`, which the check of the
revision refuses with the message of a key of a primary zone, and `null` changes nothing.
`PATCH /api/zones/{id}` takes a stub as it takes a primary, so the row holds for the route too. The
check of a hand edit passes a change of the settings of a stub that runs, which holds no records of
this server, and the check of the revision judges the files that land (review ZRP-P-001, decision
130, the task below). A stub with any trace of a journal of a primary zone under its id takes no such
change (decision 14).

In `server.toml` an empty list and `null` both take the blocks out, as ADR-092 point 5, because no
rule is the default there. An equal list keeps the text, compared on the checked rules, so no table
and a table with no rule are not equal.

`GET /api/zones/{id}` answers the rules of a primary zone in `replication.transfer`, as
`zone.toml` names them (decided on 2026-11-01), in the shape of `zones.transfer` of
`GET /api/server`. `{"allow": [...]}` holds the rules of the file in its order, each
`{"from": [...]}`. `null` means that the file holds no `[transfer]` table, so the zone takes the
rules of `[zones]`, which `GET /api/server` answers. `{"allow": []}` means a `[transfer]` table with
no rule, so the zone is closed. The field is required and nullable in the schema, so a client tells
`null` from a table. `replication` is absent from the list of zones and from a stub zone. The
read answers the value of `zone.toml` alone, never the rules that the zone takes from `[zones]`.
The task that opens the routes covers the write half of the transfer part of the API criterion of
the phase.

**Manual pages.**

| Page                         | Gains                                                                         |
| ---------------------------- | ----------------------------------------------------------------------------- |
| `manual/configuration.md`    | `[[transfer.allow]]` in `[zones]` and in `zone.toml`: `from`, the AND and the OR, the default, the bounds, the rules with `query_from` and with the zones below, the warnings |
| `manual/zones.md`            | A section "Zone transfers": who can transfer, what goes, which zones never go, plain TCP alone, a VPN until TLS, a first test with `dig axfr` |
| `manual/troubleshooting.md`  | Each refusal of the table and what to change, and a transfer that stops part way |
| `manual/observability.md`    | The three metrics, and the reason `transfer`                                  |
| `manual/query-log.md`        | The row of a transfer                                                         |
| `manual/rfcs.md`             | RFC 5936 as Partial, and RFC 1995 as Partial                                  |
| `manual/api.md`              | Generated again                                                               |

`manual/configuration.md` has a test that holds it to each key of `config::raw`, so the key and its
entry land in one commit.

### Security

A transfer hands over a whole zone, so the zone is private by default and opens only by an explicit
rule.

- **No new listener and no new port.** A transfer uses the TCP listeners of `listen`, which already
  refuse a wildcard address (ADR-035). The exposure is a new kind of answer on a listener that
  exists, so the rule of a listener applies to the whole of it.
- **Deny by default.** No rule, no transfer, loopback included. A client must match a rule, sit
  inside `query_from`, and sit inside the `query_from` of each zone below it (ADR-303).
- **One code for a stranger.** A client that no zone allows gets REFUSED with code 18 for every
  name, whether a zone is there or not. It learns nothing about which zones exist.
- **A wide rule is a choice in the open.** A rule that reaches a whole family is accepted, because
  RFC 5936 asks for a way to open a zone to all. Each check of the revision warns with the name of
  the zone.
- **An address is trust in a network, not proof of a sender.** A TCP handshake proves that the reply
  reached the address. It does not prove which program sent the query. The manual says so, as it
  says for an update policy by address (ADR-071). `05-tsig.md` brings a proof.
- **Bounded cost.** A stranger costs one refusal message and a count in the limit of starts. A
  client that the zone allows costs at most 2 places, 6 starts a minute, 1 GiB an hour, and a share
  of the retained budget.
- **Check the denial first.** The first tests of the decision and of the stream are a client that no
  rule allows, a client outside `query_from` and a client outside the `query_from` of a
  descendant. Each gets its refusal and no record, and each beside its control, the same client
  allowed, which gets the zone.
- **Inside a cluster.** A transfer serves external secondaries alone. Zone data between the nodes of
  a cluster goes through the cluster log (ADR-007).

### The serial witness (ADR-191)

The last exit criterion of the phase is the witness of ADR-095 Decision 12, and
`01-serial-witness.md` builds it before this feature. This feature relies on it in three places:

- Every zone that answers holds a serial that is not behind one it served, and one serial names one
  content, inside half the serial space from the first serial of its apex. So a transfer needs no
  check of its own on the serial.
- A zone that the witness stops answers SERVFAIL for every name, for each of its reasons. The
  transfer reads it as a stopped zone, and never sends a zone whose `SerialMove` waits.
- A `SerialMove` writes up to three change transactions, and only the last serial serves. A transfer
  sends the published zone, so it never sees the middle steps. `03-ixfr.md` decides how an
  incremental answer crosses them.
- Decision 12 asks for a test of the SOA of a restored zone, directly and for a transfer. The
  witness feature holds the SOA half. A task here holds the transfer half: a restored zone transfers
  with the moved serial, and a zone that the witness stops answers a transfer with SERVFAIL.

### What later features add

- **IXFR (`03-ixfr.md`).** The changes since a serial, from the journal (ADR-070). It extends
  `Transfer` with an incremental kind and `Reader` with the incremental form. IXFR over UDP gets its
  answer there.
- **NOTIFY (`04-notify.md`).** The secondaries hear of a change at once, rather than at the refresh
  time.
- **TSIG (`05-tsig.md`).** The condition `key` in a rule, a signature on every message of the
  transfer, the room for it that `Pack` keeps, and the reading of a TSIG record in a query.
- **XoT (`06-xfr-over-tls-quic.md`).** A transfer over DNS over TLS and DNS over QUIC, under RFC
  9103.
- **Secondary zone kinds (`09-secondary-zone-types.md`).** The client exchange, the secondary kind,
  `secondary.zone`, the timers and the atomic load. A secondary can then serve transfers of its own
  zone too, and that file decides whether it does.
  It also gives each set of the received records one TTL (RFC 2181 section 5.2). The reader of
  this feature lowers the TTL of copies of one record alone, and leaves the other records of a set
  with their own. That file does not exist yet, so its task line goes in when it is written.

## RFC conformance and deviations

RFC 5936 becomes `partial`: this feature serves transfers and reads a stream, and
`09-secondary-zone-types.md` builds the secondary. RFC 1995 becomes `partial`: this feature answers
an IXFR over TCP with the whole zone or one SOA, and `03-ixfr.md` sends the changes.

Each deviation, plainly:

1. **Deviation from RFC 5936 section 2.2.1 note e).** The RFC recommends NOTAUTH for a zone that the
   server does not hold. This server answers REFUSED with code 18 in two cases: a name outside every
   zone of the operator, and a client that the zone does not allow. NOTAUTH goes only to a client
   that the zone allows, for a name below its apex. NOTAUTH to everyone tells any client which zones
   exist. The update path makes the same choice against RFC 2136 section 3.1.1.
2. **A reading of RFC 5936 section 4.1.2.** The RFC cancels every transfer of a connection that is
   "closed remotely". This server reads a TCP half-close as a client that still reads, and lets
   every admitted answer drain. A reset or a failed write is a closed connection, and cancels every
   transfer. A strict reading cancels at the half-close too. A client that closed its half after its
   query then gets no zone.
3. **Closed by `03-ixfr.md` (task 15b, ADR-195).** An IXFR over UDP was REFUSED, where the RFC
   answers it with the SOA of the server. A server of one node now answers it with that SOA, so
   the client asks over TCP. The gate `Whole`, which a cluster keeps until phase 14, still
   refuses it.
4. **Closed by `03-ixfr.md` (task 15b, ADR-195).** An IXFR over TCP got the whole zone. A server
   of one node now sends the differences that it published since its start, and the whole zone
   where it holds none from the serial of the client.
5. **Not offered: one record per message (RFC 5936 section 7.1).** The RFC allows a server to send
   one record per message to an old client that needs it, by configuration. No client of the last
   twenty years needs it, and no setting turns it on.
6. **A choice for the reader, where the RFC says nothing.** A record outside the zone fails the
   whole transfer, where BIND drops the record with a warning.
7. **A choice where the RFC says nothing: a parent and the zones below it.** A parent is refused
   to a client that a hosted zone below it refuses, at a cut or not (ADR-303). RFC 5936 section 3
   asks for every record of the zone. This server never sends a smaller zone in its place. It
   refuses the whole transfer, so a secondary never holds a zone with records taken out.
8. **Not a deviation: the size of a message.** The RFC asks for enough records to make the overhead
   of a message small, up to what fits. A message here aims at 16,000 octets, so that every name of
   a message within the aim stays inside the reach of a pointer. That is some 300 to 600 records a message.
9. **Not a deviation: RA is 0 and RD is copied,** as the RFC recommends. The question goes in the
   first message alone, which the RFC allows.
10. **Not a deviation: names hidden by a cut or a DNAME (RFC 5936 section 3.5).** A zone of this
    server cannot hold them, so a transfer has none to send. `09-secondary-zone-types.md` decides
    what a secondary does with a primary that sends them.
11. **Not a deviation: the limits.** A third transfer of one client, or an eleventh on the server,
    gets SERVFAIL, and the connection stays open. Section 4.1.2 asks a server to handle several
    transfers on one connection, and leaves the number to local policy.

The status column of `docs/00-project/03-rfc-index.md` changed in the task that opens transfers:
both RFCs are `partial`, with this file as their owner. RFC 1995 is `partial`, with `03-ixfr.md` as
its owner. Task 15 of that file opened the gate `Settings::ixfr` for one node.

## Decisions

The maintainer decided three questions on 2026-10-27:

- The serial witness is its own feature, `01-serial-witness.md`, and it comes before this one. Every
  later feature moved down by one.
- The access rules are `[[transfer.allow]]` tables: AND inside one table, OR across tables.
- A transfer of a parent is refused to a client outside the `query_from` of any hosted child zone at
  a cut of the parent, with a warning at the check of a revision. On 2026-10-30 ADR-303 widened it
  to every hosted zone below the parent, at a cut or not.

On 2026-10-28 the maintainer decided the other questions. Each decision is the design that this file
describes:

- **What of the consuming side lands here.** The reader lands here, in `dns-proto`, with its fuzz
  targets and its modes. ADR-196 gave it two modes on 2026-10-28, `Axfr` and `Ixfr`, in place of
  the three of ADR-192. The client exchange, the secondary kind, its file and its timers wait for
  `09-secondary-zone-types.md` (ADR-192).
- **A rule open to a whole family of addresses.** The check accepts it, with a warning that names the
  zone. It does not refuse it.
- **A rule that reaches past `query_from`.** A client needs both at run time, and the check warns.
  The revision is not refused.
- **The code for a name that this server does not hold.** REFUSED for every client that the zone does
  not allow, and for a name outside every zone. NOTAUTH only to an allowed client, below the apex.
- **IXFR in this feature.** An IXFR over TCP gets the whole zone in the form of AXFR, or one SOA where
  the client holds the serial or a newer one. It is not refused until `03-ixfr.md`.
- **Limits.** Constants, as in "Limits and timeouts". They are not keys of `node.toml` now.
- **A zone with an ANAME that a rule reaches.** The check warns, and the transfer is refused with
  code 18 and a text. The revision is not refused.
- **The code of a transfer past a limit.** SERVFAIL, and not REFUSED.
- **The transports of a transfer.** Plain TCP alone. DNS over TLS and DNS over QUIC wait for
  `06-xfr-over-tls-quic.md`.

On 2026-11-01 the maintainer let three tasks of this file run before `01-serial-witness.md` is done:
the `PATCH` of the rules, the queue of a transfer and its life. No transfer opens before the task
that opens transfers. The maintainer decided four more questions with them:

- **An empty list and `null` in the rules of a zone.** An empty list closes the zone, and `null`
  gives it back the rules of `[zones]` (ADR-310).
- **The drain at a half-close of ordinary queries.** The decision was that it waits behind the
  switch of "The stream on TCP" with the transfers. What was built differs: the reader of a
  connection drains a half-closed connection for both profiles, so the drain of ordinary queries
  landed with that reader, and the switch chooses only the entry point of a query (review
  R-B13A-2).
- **DNS over TLS.** It keeps today's path until `06-xfr-over-tls-quic.md`.
- **The rules of a zone in `GET /api/zones/{id}`.** `replication.transfer`, with the three
  states of ADR-310: a table with rules, `null` and a table with an empty `allow`. `replication` holds what `zone.toml` names
  for replication, so the notify list of `04-notify.md` is `replication.notify`, beside the rules.

## Tasks

Each task is one commit of about 400 changed lines, tests included, in this order. The tasks need
`01-serial-witness.md` done.

- [x] Documents: ADR-190, ADR-192 and ADR-193 in the log.
- [x] `dns-proto`: `RData::wire_len` and `Record::wire_len`, the length of a record with every
      name in full, which bounds a record before a byte of it is copied.
      - Test: the length of one payload of every type a zone holds, and of the DNSSEC and mail
        types from their wire forms. The fuzz target `rdata_parse` checks it on every payload.
- [x] `dns-proto`: `transfer::Pack`, the writer of the messages of a transfer.
      - The header of the spec. The question and the OPT record go in the first message alone.
      - The aim of 16,000 octets, the room for the additional section, and `Oversized`.
      - Tests on hand-written octets: the bits of the header from every state of the query, the
        question as the query wrote it, the room of the OPT record, and a set split across
        messages.
- [x] `dns-proto`: tests of the compression and of the bound of a message of `Pack`.
      - The case kept by compression, with `Www` and `www` in one message. No pointer inside the
        data of SRV, RP and an unknown type. No pointer to a name past offset 16,383.
      - A record alone past the aim. A record of 65,500 octets of data that fills 65,535 octets,
        and `Oversized` at 65,501, at RDLENGTH 65,535 and 65,536, and for 1 MiB. The question and
        the OPT record of the first message count. An empty iterator gives no message.
- [x] `dns-proto`: `transfer::Reader` in the mode `Axfr`, with `Step`, `Transferred::Whole`,
      `Limits` and `TransferError` (ADR-196).
      - Each check of the table, in its order. The limits count what arrives: records, messages and
        the octets of each whole message. `Empty`, and `finish` with `Unfinished`.
      - Tests: each check of the header with its control. A stream of three messages with a record
        set split across two, as the base of every test of the reader.
- [x] `dns-proto`: tests of the checks of the question, the records and the limits of the reader.
      - Each error with its control: the question, an authority record, the first record, an empty
        message, the class, the zone, a type that holds no data (TSIG, 128 to 255, 0 and 65535),
        an SOA that is not the first, a record after the end.
      - Two faults at once, for rows of the order next to each other: the earlier row wins.
      - A stream that ends early. Each limit, exactly. A stream of one record repeated, stopped by
        the limit. TC and AA do not matter.
- [x] `dns-proto`: the duplicates of a transfer, dropped by canonical form without the TTL. The
      first copy stays, with the lowest TTL of its copies. The TTL of a set waits for
      `09-secondary-zone-types.md`.
      - Tests: a copy in another case, and two TTLs in each order.
- [x] `dns-proto`: the mode `Ixfr` of the reader, with `Transferred::Current` and `OverTcp`, and
      `is_ahead` in `dns-proto` (ADR-196).
      - The table of forms, with the rules at 2^31.
      - Tests: a lone SOA at C, behind C, ahead of C and 2^31 from C, over TCP and over UDP. An SOA
        of the apex as the second record. A whole zone at C. TC over UDP is `Truncated`, and over
        TCP it reads.
- [x] `zone`: `is_ahead` becomes a re-export of `dns_proto::is_ahead` (needs the zone work of
      `01-serial-witness.md` landed).
- [x] `state`: the private `is_ahead` of `witness.rs` reads `dns_proto::is_ahead`, so one rule of
      RFC 1982 exists. Found by the plan of the `tadoru` task (D6), and left to the lane of `state`.
      - `witness.rs` imports `dns_proto::is_ahead` in place of its own copy, whose text was the
        same, so no answer changes. `is_inside_bound` stays in `state`, because `state` cannot read
        `zone`.
      - Test (`witness/tests.rs`): the order at its edges (equal, one step across the wrap each
        way, the last distance that is ahead, and 2^31 apart each way), a seeded sweep against the
        words of RFC 1982 section 3.2, and a serve across the wrap, with a serve back refused.
        Breaks run: serials compared as plain numbers, and a distance of 2^31 taken as ahead.
- [x] `dns-proto`: the fuzz target `transfer_pack`.
      - `transfer_pack`: each message reads as a message, holds the records in their order, and
        stays inside 65,535 octets. Each message is what `Message::write` writes for its parts.
        Its seeds are record sets that `cargo test -p dns-proto seeds` writes, and `cargo test`
        replays them through the target.
      - `01-wire-format-and-transports/08-fuzzing.md`, `ci.yml` and `nightly-fuzz.yml` list the
        target. Zeus adds it to `AGENTS.md` outside the commit, because that file is not in the
        tree.
- [x] `dns-proto`: the property test of a transfer.
      - A property test with a seeded generator: random zones of 21 types, the DNSSEC types and
        SVCB and HTTPS among them, go through `Pack` and back through `Reader`. Its control is a broken writer that drops the last record, and that run must fail.
        A second control drops the closing SOA, and copies put in a zone read back without them.
- [x] `dns-proto`: the fuzz target `transfer_read`.
      - Its input is a stream of whole frames and a mode. In a `Done` the target checks each rule
        of the table on its own: the ID, the type of the question, the first and the closing SOA,
        an empty authority section, nothing after the end, no record twice, the form of an IXFR
        answer, and the limits. It feeds empty messages,
        and ends streams early through `finish`. After a `Done`, a later frame of the same ID is a
        trailing frame. `cargo test -p dns-proto seeds` writes its seeds, in each mode and form,
        and `cargo test` replays them through the target.
      - `08-fuzzing.md` and the two workflows list the target, and Zeus adds it to `AGENTS.md`.
      - The 60-second smoke runs of both targets run in CI, because this machine has no
        `cargo fuzz`.
- [x] `dns-proto`: a model of the reader in the target `transfer_read`.
      - A second reader of its own, with its own map of copies and its own serial order, reads the
        same frames by the order of the checks and predicts each outcome to the variant and its
        fields, the case of the records included, and the frame at which the answer ended.
- [x] Documents: ADR-303, which widens the check of a child to every hosted zone below the zone,
      and names `IpNet::union_covers` as the covers of ADR-190. The task lines of `zone` split into
      seven, and the tests that need `config` or `pipeline` go into those task lines.
- [x] `zone`: `TransferRule`, `TransferRules`, `Requester`, `Overrides::with_transfer` and
      `Overrides::transfer`.
      - The eight callers of `Overrides::new` stay as they are. A rule holds 1 to 64 networks, and
        a list at most 16 rules, by construction.
      - Tests: the condition `from` inside a rule and the OR across rules, each with its control.
        A rule has one condition until `05-tsig.md` adds `key`, which brings the test of the AND.
      - Tests: the address read canonical, the bounds, and the rules kept through an update, a
        replay and a stop.
- [x] `zone`: `Zone::transfer_order`.
      - Tests: every record of `holds` once, the SOA first and last and nowhere else, no `;off`
        record, no ANAME, and the NS and DS sets of a cut with their glue. The set equals
        `Zone::transferable`, the transferable part of the digest of `01-serial-witness.md`. The
        ANAME part of that digest is no part of a transfer, and its own test is in that file. A
        stopped zone gives nothing.
      - A property test over drawn zones. The same rules run in the fuzz target `zone_read` and in
        `tests/regressions.rs`, from one file.
      - The target compiles with nightly here. Its 60-second smoke run is owed to CI, because this
        machine has no `cargo fuzz`.
- [x] `zone`: `Zones::at_apex` and `Zones::descendants` (ADR-303).
      - Tests: `at_apex` gives the `Arc` the set shares, and finds no zone turned off, no zone this
        build serves itself, and no name below an apex. `descendants` finds a hosted zone at a cut,
        one below a cut and one with no cut, a stopped one, and no zone turned off or built in.
- [x] `dns-proto`: `heap_bound` of `Name`, `RData` and `Record`, and `heap_block`.
      - Each owned block at its capacity, rounded as an allocator rounds it, nested parts included.
      - Tests: one payload of every type, the ids of SVCB and the items of APL, a borrowed name. The
        fuzz target `rdata_parse` checks that the bound is never below `heap_size`.
      - The target compiles with nightly here. Its 60-second smoke run is owed to CI, because this
        machine has no `cargo fuzz`.
- [x] `zone`: `Zone::footprint`, by structure.
      - Every heap field of `Zone`, each map by its buckets.
      - Tests: each field, with its control.
- [x] `zone`: the measure of `Zone::footprint`.
      - The gate: in a fresh child, the slope of resident memory over several versions held at
        once, less 1 MiB, never passes `footprint`, for zones of A records, many names, TXT, times,
        cuts, and worst-shape SVCB and APL. The ratio is recorded and does not gate.
      - A measure of zones of 1,000, 10,000 and 100,000 records, and of 300,000 names, and a
        benchmark of the time of `footprint`. `docs/99-reference/benchmarks.md` records both, with
        the commit hash.
- [x] `dns-proto`: the property test of `IpNet::union_covers` against a walk over small
      prefixes, in both families and at both ends of each.
- [x] `config`: `[[zones.transfer.allow]]` in `[zones]` of `server.toml`, read and checked.
      - One reader of a `[transfer]` table for both files: `from` in the forms of `query_from`, 16
        rules, 64 entries, and a rule with no `from`.
      - `manual/configuration.md` gains the entry, `manual/troubleshooting.md` the refusals, and
        `manual/api.md` is generated again. The read schema holds `zones.transfer.allow`, and the
        body of `PATCH /api/server` leaves it out until its own task (`deferred_arrays_of`).
      - Tests: each refusal with its control.
- [x] `config`: `[[transfer.allow]]` in `zone.toml`, which replaces the rules of `[zones]` whole.
      - The refusal on a stub, and `[transfer]` with no `allow`, which closes the zone.
      - `manual/configuration.md` gains the entry.
      - Tests: each refusal with its control, through the check of `zone.toml`.
- [x] `config`: the rules of a zone replace those of `[zones]` whole, in a config root read as the
      start reads it. A zone with no rules takes the rules of `[zones]`, rules of `zone.toml`
      replace them, and `allow = []` closes the zone, each with an address that only `[zones]`
      allows and one that only `zone.toml` allows. `GET /api/server` answers the rules. This is
      the config half of review AZ-005, which the `tadoru` line closes.
- [x] `config`: the warning of a rule open to a whole family, or to a network wider than a `/8`
      of IPv4 or a `/16` of IPv6.
      - A list of networks becomes merged intervals, and a network is one search in them, held to
        `IpNet::union_covers` by a property test (review AC-001).
      - Tests: each warning with its control, in both families. A union of `0.0.0.0/1` and
        `128.0.0.0/1` warns. A zone of the server's own warns nothing.
- [x] `config`: the warning of a rule past the `query_from` of its zone.
      - Each `query_from` of the set becomes intervals once.
      - Tests: each warning with its control, in both families. `10.0.0.0/8` against a
        `query_from` of `10.0.0.0/16` warns, and a list names 8 ranges and counts the rest.
- [x] `config`: the warning of the zones below a zone whose `query_from` refuses part of a rule
      (ADR-303).
      - One warning per zone, with capped lists (review AC-002). A test counts the work of the
        largest legal set (review AC-001).
      - Tests: a zone below at a cut, below a cut and with no cut, each with its control, in both
        families. A stopped zone below counts, and one turned off does not.
- [x] `config`: the warnings of an ANAME and of a record too large for any message.
      - The edge of a message is the one of `Pack`. A record names `records.zone`, also where a file
        that it includes holds it (review AC-006).
      - Tests: each warning with its control, and the edge of a message by hand and by `Pack`.
- [x] `config`: the warnings in the log once per new revision, at most 64 and a line for the rest.
      - The decision that a revision is new is made under the publishing lock, and the lines come
        after the publication (review AC-005).
      - Tests: one log line per new revision and none for an update, two writers of one revision,
        and a writer held behind another.
- [x] `config`: the writer of blocks reads an array of tables under a table (`command/blocks.rs`).
      Split from the task of the `PATCH` on 2026-11-01. The API still refuses the two names.
      - The dotted name in `ArrayOfTables`, the parent tables, `Same::Zone` and
        `rules::Emptied`. In `zone.toml` an empty list keeps a `[transfer]` table, so the zone
        stays closed, and a `null` takes it out (ADR-310).
      - Tests: the blocks go after every key of `[zones]`, wherever `[zones]` stands, keep the
        comments above each block by place, and an equal list keeps the text. An empty list and a
        `null` from each state of `[transfer]`, read back as closed or as the rules of `[zones]`.
        Seeds of `setting_write` for both names.
- [x] `config`: the name of a list of tables, and of the table that holds it, read as a TOML key
      path, as the applier reads a key (review ZRP-P-003). Split from the task of the `PATCH`
      below on 2026-11-03, so that each commit holds the tests of its code (review R-ZRP-001).
      - What it built. `config::rules::array_named` gives the list that a name names, and
        `blocks::array_of` calls it. `config::rules::array_inside` gives the list that a table
        holds: `transfer.allow` for `transfer` of `zone.toml`, and `zones.transfer.allow` for
        `zones.transfer` of `server.toml`. `deferred_arrays_of` stays until the task of the
        `PATCH`.
      - Test: each spelling of a key path. The controls are a sibling key, `[zones]`, the table of
        another file and a key under the list.
- [x] `config`: a key of a table that only the header of a list of tables made, such as `zones`
      of `[[zones.transfer.allow]]` in `server.toml` as it ships, comes to life where the file
      documents the table (review A-ZRP-001). Added on 2026-11-03. The edit of the document wrote
      `[zones]` above the banner of the file.
      - What it built. Where a table has no header of its own and holds only tables
        (`holds_only_tables`), `set_in_text` brings its commented header and the commented line of
        the key to life in place. A commented header with a comment after it comes to life with
        its comment. Where the file documents no header, the header and the key go right above
        the first block of the table (`header_above_blocks`, review R-ZRP2-001).
        `only_this_table_key_arrived` then takes the tables that the table held. `[transfer]` of
        `zone.toml` holds `allow` alone, which the writer of blocks writes, so the shape does not
        reach `set_in_text` there.
      - Tests: the file as it ships with a list of rules, then `zones.default_ttl` and
        `zones.retry`. `[zones]` stands where `# [zones]` stood, the text above it is the text as
        it shipped, and the rules and both values read back. Four more files, each held to its
        whole text: a banner above the blocks, a key and a comment above them, a commented header
        with a comment after it, and a file of CRLF.
- [x] `config` and `api`: `PATCH /api/server` takes `zones.transfer.allow`, and `PATCH
      /api/zones/{id}` takes `transfer.allow`, as `[[...]]` blocks (ADR-092, ADR-310). Split in
      four on 2026-11-03: the two `config` tasks above, this one, and the tests of the bounds and
      the headers below (review R-ZRP-001).
      - `deferred_arrays_of`, the refusal "a PATCH does not change yet" and `holds_deferred` go.
        The body schema of `PATCH /api/server` gains `zones.transfer.allow`.
      - `manual/configuration.md`, `manual/troubleshooting.md`, `manual/api.md`.
      - Tests: a `PATCH` of each route with rules, `[]` and `null`, read back, and
        `POST /api/server/check` beside the save. The fuzz target `settings_body`.
      - What it built. `settings_payload` refuses the table that holds a list by its own name
        with 400, in any spelling, and takes the list. `tables_as_toml` finds the list with
        `array_named`. `patch_zone_rules` gives the body schema the rule of
        `zones.transfer.allow`. The texts of `allow` and of a rule name the blocks of both files
        (review A-ZRP-003). The fuzz model names the two held tables by hand (`HELD_TABLES`), and
        it reads a list of tables by its key path (ZRP-P-004). `POST /api/server/check` takes the
        body of the `PATCH`, so it takes the list too.
      - Tests (`zone_changes/transfer_tests.rs`). Each reads the change back from the file and
        from the revision, not from a read of the API (ZRP-P-002).
        - The server with a list, `[]` and `null`, and one text for the last two.
        - Each route by a quoted name. A key of no tables is the control.
        - The held table in four spellings. A sibling key is the control.
        - Each of the four states of `[transfer]` with a list, `[]` and `null`.
        - `POST /api/server/check` beside the save, with a list, an equal list, `[]`, `null`, 17
          rules and the held table. The check records nothing: no row of the audit, and no new
          revision (review R-ZRP-002, R-ZRP2-002).
        - The rules, then `zones.default_ttl`, on the file as it ships (review A-ZRP-001).
        - The schema of `PATCH /api/server` holds the list, with 16 rules at most, and not its
          table.
        - Seeds of `settings_body` for both lists, the quoted table and two sibling controls.
- [x] `api`: the tests of the bounds and the headers of a `PATCH` of the rules of transfers. 17
      rules, a rule with no `from`, a rule with an unknown key and 65 networks get 422 on each
      route. A stub zone keeps the 404 that names it (see the open task below). An equal list with
      no key spends no revision on each route (review ZRP-P-005).
      - Tests (`zone_changes/transfer_tests.rs`):
        - 17 rules and 65 networks get 422 on each route, with nothing written. 16 rules and 64
          networks pass. An empty `from`, no `from` and an unknown key each get 422 with their own
          setting and words (review R-ZRP-003).
        - A stub zone gets the 404 that names it for each body, and a missing id gets the plain
          404.
        - The matrix of ZRP-P-005. A keyless equal list spends no revision, on each route (review
          A-ZRP-004). A keyed one spends one, and a repeat answers the same. A stale `If-Match`
          is 409 though the list is equal. A frozen zone is 409 for a change, and takes a `null`
          that changes nothing.
        - A zone with an ANAME takes rules, and its revision warns. A viewer gets 403.
- [x] `api` and `config`: `PATCH /api/zones/{id}` takes a stub zone, so a list and `[]` of
      `transfer.allow` meet the check of the revision (422) and `null` changes nothing (review
      ZRP-P-001). The task is the route alone (decision 130).
      - What it built: the route takes `stub_zone` beside `operator_zone`. In the applier
        (`crates/config/src/command/hand_edit.rs`), a change whose every edit of a zone is a `Set`
        or an `Unset` of its `zone.toml`, the change of the routes of settings, of a stub that runs
        (read with every check of a stub, `zones::reads_as_stub`) passes the check of a hand edit
        and of the freeze where no journal left a trace under its id. A trace is a freeze state that
        is not free, a journal file in the state root, whatever it holds, a `journals` row of the
        ledger that names the zone, or a statement of its freeze state read from its own table, so
        one whose command row is gone counts (review R-SN-002); a look that fails counts as one. A
        stub with a trace takes no such change, one equal to the files that run included (R-SN-001):
        422, `this stub holds the journal of a primary zone; delete the stub first, then make the
        zone again`, with what it found (decision 14), and that a stub made again under the id holds
        the same journal and takes no change of its settings either (decision 137): only the
        deletion of that journal, a parked task of `09-authoritative-zones/10-dynamic-updates-later.md`,
        unlocks it. A command that deletes a stub whole, as `DELETE /api/zones/{id}` and
        `tadoru zone delete` make it, always lands and keeps the journal, and the zone made again
        over a journal that ends in a freeze is published frozen (decision 8). A deletion of its
        files by hand still meets the watcher, which holds a zone over a frozen journal before the
        replay (R-SN-003). A hand edit of a stub's files keeps the refusal of a running revision
        that does not read as a zone with records, and a rollback and a restore keep their own
        checks: the change does not reach them. `name` and `kind` stay refused on the route, so a
        `PATCH` keeps a stub a stub.
      - `tadoru zone enable` and `tadoru zone disable` send that `PATCH` for a stub zone too, as
        for a primary, and give the words of a refusal (review A-SN-002). They refused a stub before
        they sent anything, and told the operator to edit `zone.toml`, which a running stub refuses.
      - Tests: `crates/config/src/command/updates/tests/stub_patch.rs` (a `Set` and an `Unset` of a
        learned and a static stub land; each trace refuses both and the deletion lands; a change
        that does not build meets the traces first; a stub over a frozen journal in the process,
        before the replay and after it, deleted and made again frozen; an equal change with and
        without a key; a stub made twice over the journal of a primary; hand edits keep their
        refusal; a rollback and a restore keep their checks), `zones::reads_as_stub_tests`,
        `holds_freeze_statement` in `crates/state`, and
        `crates/api/src/zone_changes/stub_tests.rs` (the three bodies of `transfer.allow` on each
        kind of stub, the keys of a stub and of a primary, the guards, a stub with a journal, the
        race of a stub made a primary). The race tests of a zone turned into a stub see the change
        land or meet the 422 of a key of a primary.
- [x] `config`, `state` and `tadoru`: a hand edit, a rollback and a restore of a stub zone that holds
      a trace of a journal of a primary meet the rule of decision 14, as `PATCH` does, and a damaged
      ledger leaves no trace unseen (r-stb4 R-STB4-001 to R-STB4-005, plan pass SR-P-001 to
      SR-P-009, review SR-001 to SR-005 and SR-A-001 to SR-A-011, decisions 171 to 174 and 190,
      ADR-332).
      - What it built. One look at the trace for every writer (`command/stub_trace.rs`), with a
        fifth source: history of a journal that the ledger holds with no row of `journals`
        (`ControlStore::unmatched_journals`), tied to a zone by a statement that binds it, by the
        zones of the commands of its last 64 places, by the link of the journal that replaced it,
        or by the header of a journal file, read before the rule of a legacy row. History tied to
        the stub is a trace, history tied to another zone is none, a journal with more places than
        the look reads counts for every stub, and history that nothing ties counts for every stub,
        unless it is a row from before migration 5 (the known gap of ADR-332 point 2). The writer
        of a zone records the row of such a journal with its zone at its first write (decision
        190). The look takes under 1 ms on a debug build over 100,000 places.
      - The kind of a zone is read from its `zone.toml` alone, so a stub whose other files do not
        read is still one, and a `zone.toml` that does not read counts as one where a trace stands.
        A hand edit of a stub is refused before its freeze state is read and names no thaw; before
        the replay, the line of the reconciler names the start. A rollback that changes such a
        stub, or turns it into a primary, is refused with 422, over a frozen journal too; one that
        drops it or leaves it lands. A blind rollback reads the zones of its running directory one
        at a time. A rollback staged by an older build and finished at the start is the accepted
        limit of ADR-332 point 6.
      - `tadoru restore` judges the stubs of the running revision before its mark and before the
        preflight of the serial witness (`ConfigManager::stubs_at_restore`): a change of such a
        stub refuses it, with both ways to delete the stub, and a drop or an equal stub goes on. A
        first run that cannot judge them is refused. A stub over a frozen journal is
        `FrozenAtRestore::HeldStub`, a warning. A run that finds the mark of the same archive makes
        the refusals warnings. The refusals of the witness name a way out for the running kind of
        their zone (`FrozenPastRestore::line_for`).
      - Tests: `state` `control/journal_history.rs`; `config` `updates/tests/stub_patch.rs`,
        `stub_rollback.rs` and the property test `stub_property.rs`, whose model of its own checks
        the content of each revision; `api` `zone_changes/stub_tests.rs`; `tadoru`
        `cli/tests/restore_stub.rs` and `restore_frozen.rs`.
- [ ] `tadoru`: the Orphan, Damaged and Waiting warnings of a restore say that the start serves the
      zone frozen, or stops it, where the restored revision holds the id as a stub, which reads no
      journal. Their words for a restored stub say that the journal stays (review SR-A-010).
- [ ] `config`: before the replay of a start, a rollback that makes a zone over a journal that ends
      in a freeze meets the freeze and names a thaw of a zone that does not run. After the replay
      it lands and is published frozen. Decide whether it passes before the replay too, as a
      command that makes the zone does (review SR-A-010).
- [ ] `tadoru`: the dry run of a restore says nothing of the stub zones of the running revision
      where it has no settled scratch copy of the ledger, while `--yes` checks them. It names each
      running stub with a journal file from the files there (review SR-A-010).
- [x] `api`: `GET /api/zones/{id}` answers the rules of `[[transfer.allow]]` of the zone, `null`
      where it takes those of `[zones]`, and an empty list where it is closed (decided on
      2026-11-01).
      - What it built. `ZoneRow` gains `replication`, a `ReplicationRow`, present for a primary
        zone on `GET /api/zones/{id}` alone, as `stub` and `anames` are. Its `transfer` is a
        `TransferRow` or `null`, and its `allow` a list of `TransferRuleRow`, each
        `{"from": [...]}`, in the order of the file, read from `Overrides::transfer` of the zone
        that runs. The names and the shape are those of `zones.transfer.allow` of
        `GET /api/server` (review A-ZR). The field is required and nullable, so the schema tells
        `null` from a table. The networks are written as `GET /api/server` writes them.
        `manual/api.md` is generated again, and `manual/configuration.md` says how to read the
        rules. The reference page writes "or `null`" for the field, from the fix of review
        A-ZR-002 that lands before the `PATCH`.
      - Tests: with a rule in `[zones]`, a zone with two rules of its own, one with no
        `[transfer]` and one with `[transfer]` alone answer the two rules in order, `null` and
        `{"allow": []}`. The list, a stub zone and a primary beside it, and the structure of the
        schema of the three rows (review A-ZR-001). A
        read leaves the revision and `zone.toml` as they were. Breaks: `transfer: None`,
        a filter that drops a table with no rule, an empty table for no table, the rules in
        reverse, `replication` on the list, and the field not required or `nullable = false`.
        The rules of the read, sent back as `transfer.allow` of a `PATCH`, change nothing in each
        of the three states. So the read and the `PATCH` take one shape (review ZRP-P-002).
- [x] `pipeline`: the decision for AXFR, first part: who may transfer. Split in five on
      2026-10-31, after the plan pass of Codex (AP-001 to AP-004).
      - `DnsService::handle_stream`, `Streamed`, and `Transfer` with the kind `Axfr`, with
        `Transfer::messages`, so each control reads its zone back through `Reader`. `handle` asks
        for no transfer: its entry refuses each one at the check of the transport.
      - `Settings::zone_transfer`, a `zone::TransferRules` beside `zone_query_from`, and
        `Policy::may_transfer`. The rows of the transport, of the shape and of the zone and the
        client, with RA 0 on every answer to a transfer.
      - Tests, the denial first: a stranger at the apex, below it and outside every zone, and a
        client outside `query_from`, each beside the allowed client. Each row over TCP, UDP and the
        encrypted transports, and through `handle`. A TSIG record gets FORMERR.
      - Required test (review AZ-005, the composition), in
        `the_rules_of_a_zone_replace_those_of_zones_whole`: with `zone_transfer` allowing A, a zone
        with no rules of its own transfers to A and refuses B, a zone whose rules allow B transfers
        to B and refuses A, and a zone with no rule refuses both.
      - Required test (review AZ-006): the requester is `Requester::new(context.client_ip())`.
        Behind a trusted PROXY header, a relay that no rule allows with a claimed client that a rule
        allows gets the zone, and the inverse is refused. A claimed client in its IPv4-mapped form
        is read as IPv4.
- [x] `pipeline`: the decision for AXFR, second part: the zones that never transfer.
      - The stub check before `covering_in`, a zone turned off, a zone that this build serves, a
        stopped zone, an ANAME, and the descendants (ADR-303), at a cut, below a cut and with no
        cut. Each with its control.
      - The row of the query log, `dns_refused_total{reason="transfer"}` and the debug line of a
        refusal. A frozen zone transfers.
- [x] `pipeline`: IXFR in this feature.
      - The check of the authority section: one SOA of class IN at the name of the question, and
        nothing in the answer section. The kind `IxfrWhole`. A current IXFR is `Streamed::Once`
        with no kind, chosen after the checks of the client, the state and the descendants, and
        compared by `dns_proto::is_ahead`.
      - Tests: an IXFR at the serial, behind it, ahead of it, and at a distance of exactly 2^31,
        which gets the whole zone.
- [x] `pipeline`: the limits of a transfer.
      - The starts, recorded after the check of the transport and enforced after the
        descendants, so a FORMERR or a refusal decided before wins (AP-001). The places, the
        octets, the retained versions and the retained budget, with the counters in
        `DnsService`, in a table of tagged keys of at most 4,096 (AP-002, ADR-306). A start makes
        both keys of its client or neither (review R-AP-001), and a prefix stays while an address
        under it stays (review R-APA-002).
      - A transfer starts only where one message of 65,535 octets fits what is left of the hour
        (review R-APA-003). The bound of versions counts each held version of the zone once, the
        live one where a transfer holds it (review R-AP-002).
      - The budget is a reservation of every version that a transfer holds, live or not, so it
        holds at every moment, across `reload_zones` too (AP-003).
      - Required order (review AZ-008): the starts, the places and `Arc::ptr_eq` against the
        held versions run before `Zone::footprint`. `footprint` runs only where a version that no
        transfer holds would be retained. A test counts its calls: a client past its starts or its
        places costs none.
      - Tests: the eleventh transfer gets SERVFAIL, and so do the third of one client, the seventh
        start of a minute (and the seventh malformed and refused queries keep their codes), a
        client with less than one message left of its octets, a third retained version and two
        live zones past the budget. A dropped transfer gives its place back. A revision does not
        reset a counter. A client at the base of its prefix keeps two counts. A start that a full
        table refused does not count once there is room, a counted client keeps its prefix in a
        full table, and a version taken just before a reload is admitted beside a held one.
- [x] `pipeline`: the stream of a transfer.
      - `Transfer::terminator` and `Transfer::end`. The octets are a bound: each message is
        charged before it is given, and one that does not fit ends the stream (AP-004).
      - The three metrics and the log lines.
      - Tests: every stream reads back through `Reader` to the records of `Zone::transfer_order`.
        A stream larger than what is left of the octets ends with the stop `octets`, and an exact
        fit is whole. A poll with an IXFR that is current gets its SOA from a server whose places
        are full.
      - Required test (review AZ-007): start a transfer, publish an update that moves the serial,
        then drain it. Both SOAs and every record come from the old `Arc<Zone>`, and the next
        transfer sends the new one.
- [x] `server`: the queue of a transfer.
      - The first message in the slot of the query, a slot for each later one under the deadline,
        at most 8 queued, and the cancel token on each item. A transfer is sent once its last
        message left the writer, and the deadline cuts it until the writer takes that message.
      - The end paths: the terminator in a slot within the write wait, or a close.
      - Tests on a duplex stream, with `Reader` as the check: two transfers and a plain query on one
        connection each get their own ID, and the plain query is answered between two messages.
        At most 8 queued. A cancelled item is skipped, and an item whose write began goes out
        whole. A record too large ends with one SERVFAIL, and the connection goes on. No free slot
        for the terminator closes the connection.
- [x] `server`: the reader of a connection that carries a transfer. Split from the life of a
      transfer on 2026-10-31, by its size.
      - The pinned read of the length, the idle timer that the count of transfers holds, the drain
        at a half-close, and the cancel at a reset or a failed write.
      - Tests: a transfer of 30 seconds outlives the idle timeout. A prefix sent in two parts across
        a wake during a transfer is read whole.
      - Tests: after `SHUT_WR`, an AXFR and an ordinary query both get their answers. A reset
        cancels an ordinary query in flight, and a failed write cancels a transfer and a query.
        A half-close in front of a task that never ends closes by its hard bound, and so does one
        whose writer holds answers for a slow client.
- [x] `server`: the end of a transfer. Split in two on 2026-10-31, after the plan pass of Codex
      (AS-001 to AS-003).
      - The check of the gate and of a drain notice before each message, the wake of a blocked
        transfer at a drain, the last message cut at the deadline or a drain until the writer
        takes it, and the reason of each cut.
      - Tests: under a paused clock, a transfer with a full queue at its deadline ends with one
        SERVFAIL. A last message that waits behind other answers is cut at the deadline and at a
        drain, and never counts as sent, whether the writer or the task meets it first. The end
        and the take of a last message are one step, in either order. A cut keeps the reason of
        its first cancel, and keeps its own reason when its connection ends during its
        terminator. A peer that stops
        reading is closed after 10 seconds with its places back. A drain set before a wait is
        seen. DNS over TLS gets REFUSED.
- [x] `server`: the watch of the trust in the relay while a transfer streams.
      - A watcher of the connection checks the trust each second while a transfer streams,
        whatever the reader waits on (review AS-001).
      - Test: a revision that withdraws the trust in the relay ends the transfer within
        the write wait of the connection, and its places come back, while the reader waits for a
        length, waits for a slot, holds part of a body, or read the end of the file before the
        transfer counted itself. Each beside a control that finishes.
- [x] `server`: the listeners of the binary refuse every transfer until the binary opens the serial
      witness. Added on 2026-11-01, after the plan pass of Codex on the `tadoru` task (AO-001,
      AO-002): the stream on TCP already reached the rules of `zone.toml`.
      - `Transfers::Refused` on the connections of `serve_bound` and of DNS over TLS.
      - Tests: the listener of `serve_bound` refuses an AXFR that the rules allow, with REFUSED and
        code 18, and the same service on a connection of the stream gives the zone. A built server
        with a rule in `zone.toml` and one in `[zones]` refuses an AXFR from 127.0.0.1 with code 18
        and no record, and answers an SOA query on the same connection.
- [x] `tadoru`: `Settings::zone_transfer` from the checked configuration, behind the refusal of the
      listeners.
      - Required test (review AZ-005), the one that closes it: a built server loads the
        configuration of the config test, a `[zones]` rule that allows A, a zone with no rules, a
        zone whose rules allow B alone, and a zone with `allow = []`. All six decisions of A and B
        run through `Policy::may_transfer`, and each matches the table of the config test.
      - What it built: `tadoru/src/transfer_rules.rs` reads the config root with `config::load`,
        builds the settings with `build_settings` as each revision does, and asks
        `DnsService::handle_stream` below the gate of the listeners. Beside the six decisions, a
        zone with no rule of its own and a `query_from` that leaves A out refuses A, so does a
        `query_from` of `[zones]` that leaves A out (review R-BDAA-003), the shipped
        `server.toml` refuses every client of a zone with no rule, loopback included, and an
        allowed client reads the zone back whole through `Reader`.
- [x] `tadoru` and `server`: open zone transfers in the binary (needs task 7 of
      `01-serial-witness.md`, which waits for tasks 11g, 12h, 13, 15, 17 and 18). It is one commit
      with every page below (AO-001). It comes right after the commit that opens the witness and
      the tests of that commit, in the same landing run, so a failure of it lands the witness
      without it and transfers stay shut (AO-002, decision 91 of 2026-11-02, which amends
      decision 64).
      - The listeners take `Transfers::Streamed`.
      - `manual/zones.md`, `manual/troubleshooting.md`, `manual/observability.md`,
        `manual/query-log.md`, `manual/rfcs.md`, `manual/blocking.md` and the line of `README.md`
        that says zone transfers are not built.
      - The words "answers no transfer yet" go from `raw.rs`, the default `server.toml`,
        `manual/configuration.md` and the generated `manual/api.md`.
      - RFC 5936 and RFC 1995 become `partial` in the RFC index, with this file as their owner.
      - Tests: a built server answers `dig axfr` from an allowed address, and refuses another. The
        manual tests pass, with a test that refuses the old words of a refusal of every transfer.
      - The transfer half of the witness test of ADR-095 Decision 12: a restored zone transfers with
        its moved serial. A zone that the witness stops, at the bound and fenced after a restore
        onto an empty state root, answers a transfer with SERVFAIL.
      - What it built: `serve_bound` serves each connection with `plain()`, which is
        `Transfers::Streamed`. DNS over TLS keeps `Transfers::Refused`. The test of `server` reads a
        whole zone from the listener of `serve_bound` for 127.0.0.1, and REFUSED with code 18 for
        127.0.0.2 on a socket bound to it. `tests/zone_transfer.rs` reads each transfer through
        `Reader`: a rule of `zone.toml`, a rule of `[zones]` and a closed zone, from 127.0.0.1 and
        127.0.0.2, each with its code. A test of its own runs `dig axfr` from both addresses. It
        skips with a printed line where `dig` is not on the path, and fails there where
        `TADORU_REQUIRE_DIG` is set. CI installs `dig` and sets it (review R-B13A-1). A zone backed up at 100 that
        transferred at 105 transfers at 106 after the restore. A zone at serial 2^31 from a first
        serial of 1 transfers, then an update that needs the next serial stops it, and its SOA and
        its transfer answer SERVFAIL, also after a restart. A zone fenced after a restore onto an
        empty state root answers SERVFAIL, and transfers at 100 after `accept`. A hand edit to a
        serial at or past 2^31 from the first is refused as an edit, so the test of the bound goes
        through an update. The test of the old words reads every page, `README.md` and the default
        `server.toml`. The text of `tadoru regex-test` for a transfer names the decision of a
        transfer in place of a refusal.
- [x] The differential test, `differential/run.sh --secondary`.
      - BIND runs as a secondary of every zone of the fixture, over AXFR from this server, the zone
        with an ANAME included.
      - It waits for each transfer. Then it asks both servers every question of `questions.txt`. The
        answers must agree, with the names of the ANAME zone left out of the comparison alone.
      - The run checks that BIND logged the refusal of the ANAME zone.
      - What it built: a third zone of the fixture, `aname.test`, holds an ANAME, and each
        `zone.toml` has a rule for 127.0.0.1. BIND runs in the network of the host, bound to
        127.0.0.1 on the port of `--theirs` alone, with no published port, no control channel and
        no NOTIFY. The run waits 30 seconds at most for each zone that must load, by its SOA with
        AA set, and names a zone that did not. It checks the refusal of `aname.test` on its own,
        in the log of BIND, and that BIND does not hold it. `sockets.py` reads the open sockets of
        BIND and of this server, and stops the run where either listens beyond loopback.
        `compare.py --leave-out` asks neither server a question of a zone with an ANAME, in every
        form of the run. It refuses a zone at or above the origin, and stops where BIND answers
        the SOA of a zone left out with AA. As a primary, BIND leaves that zone out of
        `named.conf`, because it reads no ANAME in a file. `run.sh --control` drops the rule of
        `sub.example.test`, and BIND must then load every other zone and not that one, and log the
        refusal (Codex plan pass, AO-003). `tadoru/tests/differential.rs` holds the fixture: it
        reads the pattern by which `run.sh` finds an ANAME out of the script and runs it, and it
        agrees with the zone reader (review A-AXD-001). Each zone has the rule that the control
        can drop, and the zone of the control holds no ANAME.
        Here, with BIND 9.20.30, `--secondary` transferred both zones, logged the refusal, and 60
        of 60 questions agreed with 3 left out. `--control` held, and the run as a primary and with
        `--exports` still agree. The workflow runs all four.
- [x] `pipeline`: the fuzz target `pipeline` gains a mode of a stream transport.
      - AXFR and IXFR questions against the zones of its fixture. Each answer reads back through
        `Reader`, in its mode, to the records of its zone.
      - A 60-second smoke run.
      - What it built: a query over TCP or TLS whose first byte divided by 5 is odd goes through
        `handle_stream`, from the client of the rule or from a stranger, by the next bit, so the
        seeds of `handle` keep their meaning. Every answer keeps the rules of the mode of
        `handle`, padding included, which both modes now share (review R-BDA-001). A stranger
        never gets a transfer, and gets only REFUSED, FORMERR or BADVERS with every section empty
        to one, equal in its header bits, its code and its EDNS record to the answer to the same
        query for a name outside every zone (R-BDA-003). A transfer comes over TCP alone, and the stream gives nothing after
        the message that ends it (R-BDA-002). The checks live in
        `crates/pipeline/src/transfer/fuzzing.rs`. `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p
        pipeline seeds` writes eleven seeds, and `cargo test -p pipeline` replays each to the
        outcome it was written for, and every seed and regression of the stream mode through its
        checks (R-BDAA-002). The smoke ran here for 60 seconds with no crash, built with nightly
        and the flags of `cargo fuzz`.
- [ ] `zone`: one lifetime for each set of a transferred zone, the lowest of its records, as RFC 2181
      section 5.2 asks. The reader lowers the lifetime across exact copies of one record alone, so
      `www A 192.0.2.1 300` and `www A 192.0.2.2 60` read back with two lifetimes in one set. The
      build of a secondary zone in `09-secondary-zone-types.md` owns the rule, and that file takes
      this line when it is written. Found by the review of the reader (R-AXA-003).
- [x] `dns-proto`: two gaps of the tests of the reader that the short check of its review found.
      - The duplicate rule `twice` of the target compares the data of AFSDB, RT, SIG, PX, NXT, KX
        and A6 octet for octet. Two copies whose embedded name differs in case alone are then
        missed. Fold those layouts too, and test TYPE18 and A6 case variants, with NSEC as the
        control (R-AX2-001).
      - The test that `SvcParam` counts its value without building it compares lengths alone. A
        count that builds the value passes it too. Count the calls of `value()` in a test build
        (R-AX2-002).
      - What it built: the fuzz work of the incremental form had already given `twice` its own
        walk of each opaque layout, `folded`, and a TYPE18 case. A new test of `twice` now takes
        each layout, A6 among them: two copies whose names differ in case alone are one record,
        and another name is another. An NSEC whose next name differs in case, and an opaque type
        of a private number, stay two. In a test build, `SvcParam::value` counts its calls on its
        thread. The test of the lengths holds that the count, the check of a value and
        `ServiceBinding::new` call it not once, and that `write` calls it once for each
        parameter. A build outside the tests has no counter.

## Testing

- **A stranger gets nothing.** With no rule, `dig axfr @127.0.0.1 -p 5300 example.com` over TCP gets
  REFUSED with code 18 and no record. With a rule for `127.0.0.1`, the same command gets the zone.
  With that rule and `127.0.0.1` outside `query_from`, it gets REFUSED again.
- **A stranger cannot list the zones.** A client that no rule allows gets the same answer, REFUSED
  with code 18, for the apex of a zone, a name below it, and a name outside every zone.
- **A child keeps its secrets.** `example.com` delegates `lab.example.com`, which this server holds
  with a `query_from` of `10.1.0.0/24`. A client allowed by `example.com` and outside that list gets
  REFUSED for the transfer of `example.com`, with the text of the descendant. A client inside the
  list gets the zone. The same holds for a hosted `x.lab.example.com` below the cut, and for a
  hosted zone that `example.com` does not cut (ADR-303).
- **The AND and the OR.** Two rules each allow their own client, and a client that neither allows
  gets REFUSED.
- **The first and last SOA.** Every stream that a test reads begins and ends with the SOA of the
  zone, and holds it nowhere else. The reader checks it, and a broken writer that sends the SOA in
  the middle fails the reader.
- **One version.** A test starts a transfer of a zone of 20,000 records, applies an update that
  moves the serial, and reads the rest. The stream holds the old serial and the old records whole.
  The next transfer holds the new ones.
- **The records match the zone.** A property test over seeded random zones compares the set of a
  read stream with `Zone::transfer_order`.
- **Case survives.** A zone with `Www.Example.com` and `www.example.com` owners transfers both in
  their own case.
- **Other queries share the connection.** An A query sent during a transfer gets its answer with its
  own ID, between two messages of the transfer.
- **A slow reader is closed.** A peer that reads nothing is closed after 10 seconds, and the gauge
  `dns_transfers_in_flight` comes back to zero.
- **A long transfer is not idle.** A transfer that takes 30 seconds on a throttled stream ends
  whole, past the idle timeout of 10 seconds.
- **A half-close drains.** After `SHUT_WR`, an AXFR and an A query both get their answers.
- **The limits.** The eleventh transfer at once gets SERVFAIL, and so do the third of one client,
  the seventh start in a minute and a third retained version. When one ends, the next one starts.
- **The time limit.** Under a paused clock, a transfer past 10 minutes ends with one SERVFAIL
  message that copies the question. The connection then answers the next query.
- **A withdrawn relay ends the transfer.** A revision that stops trusting the PROXY relay of a
  connection ends its transfer within the write wait of the connection.
- **IXFR.** An IXFR at the serial of the zone gets one SOA. One behind gets the whole zone in the
  form of AXFR, with the question type IXFR, and so does one at a distance of 2^31. Over UDP it gets
  REFUSED.
- **BIND as a secondary.** `differential/run.sh --secondary` makes BIND a secondary of the fixture,
  and its answers match this server's.
- **Fuzz.** `transfer_pack` and `transfer_read` in `crates/dns-proto/`, and the stream mode of
  `pipeline` in `crates/pipeline/`, each for 60 seconds with no failure:

  ```bash
  cargo +nightly fuzz run transfer_read fuzz/corpus/transfer_read fuzz/seeds/transfer_read \
    fuzz/regressions/transfer_read -- -max_total_time=60
  ```

## References

- [RFC 5936](https://datatracker.ietf.org/doc/html/rfc5936) - DNS Zone Transfer Protocol (AXFR).
- [RFC 1034](https://datatracker.ietf.org/doc/html/rfc1034) section 4.3.5 - zone maintenance and
  transfers, the refresh, retry and expire of a secondary.
- [RFC 1035](https://datatracker.ietf.org/doc/html/rfc1035) section 4.2.2 - the framing of a message
  over TCP. Section 4.1.4 - compression.
- [RFC 1982](https://datatracker.ietf.org/doc/html/rfc1982) - serial number arithmetic.
- [RFC 1995](https://datatracker.ietf.org/doc/html/rfc1995) sections 2 and 4 - the IXFR query, and
  the whole zone as its answer.
- [RFC 3597](https://datatracker.ietf.org/doc/html/rfc3597) section 4 - compression of names in the
  data of a type.
- [RFC 4034](https://datatracker.ietf.org/doc/html/rfc4034) section 6.2 - the canonical form of a
  record.
- [RFC 7766](https://datatracker.ietf.org/doc/html/rfc7766) section 6.2.3 - the idle timeout of a
  connection.
- [RFC 8914](https://datatracker.ietf.org/doc/html/rfc8914) - Extended DNS Errors 18 and 20.
- [RFC 9103](https://datatracker.ietf.org/doc/html/rfc9103) - zone transfer over TLS,
  `06-xfr-over-tls-quic.md`.
- `01-serial-witness.md` - the serial witness, which lands first.
- `09-authoritative-zones/05-dynamic-updates.md` - the rule of who learns that a zone exists.
- `09-authoritative-zones/08-zone-defaults.md` - `query_from`, and `zone::is_ahead`.
- `09-authoritative-zones/03-aname.md` - ANAME, and why it is not transferred (ADR-068).
- `01-wire-format-and-transports/06-tcp-transport.md` - the TCP loop, its timeouts and its channel.
- `08-encrypted-transports/07-proxy-protocol.md` - the gate of a connection and the bound of a
  drain.
- ADR-007, ADR-035, ADR-068, ADR-070, ADR-071, ADR-092, ADR-095 Decision 12, ADR-190 to ADR-194,
  ADR-196, ADR-303, ADR-306 and ADR-310.
