# Zone Defaults

Tracked in [#191](https://github.com/bitcldr/tadoru/issues/191).

## What

This file sets the values that a zone gets where nobody wrote one. It says how the serial of a zone
moves, and which clients can ask a zone at all.

- `server.toml` gains a `[zones]` table: the lifetime of a record that the API adds without one, the
  SOA of a zone that the API creates, and the scheme of the serial.
- A zone overrides each of them in its `zone.toml`.
- `query_from` lists the networks that get answers from a zone. Every other client gets REFUSED.

## Why

`POST /api/zones` creates a zone from a name alone (`07-zone-types.md`). The server then writes a
SOA and an NS set, and it needs the values for them. Without defaults, every call carries ten fields
that are the same for every zone of the operator.

The server moves the serial of a zone on each update, each record change and each challenge of ACME.
How it moves is a choice that operators care about. A serial that reads as a date tells them the day of
the last change. A counter never runs out of room within a day. BIND offers the same three schemes
under the same names.

A zone for `home.arpa` on a server that also answers the internet must not answer the internet. The
recursion list of phase 04 keeps strangers from recursion, and nothing keeps them from the zones.
The reference server has a query list per zone, and this is the same list.

## Spec

### The SOA (RFC 1035 section 3.3.13, RFC 1912 section 2.2, RFC 2308)

| Field   | Means                                                       |
| ------- | ----------------------------------------------------------- |
| MNAME   | The primary name server of the zone                         |
| RNAME   | The mailbox of the person responsible, with `.` for the `@` |
| SERIAL  | The version of the zone, compared by RFC 1982 arithmetic    |
| REFRESH | How often a secondary checks the serial                     |
| RETRY   | How long a secondary waits after a failed check             |
| EXPIRE  | How long a secondary serves the zone without a check        |
| MINIMUM | The lifetime of a negative answer (RFC 2308 section 4)      |

[RFC 2142](https://datatracker.ietf.org/doc/html/rfc2142) section 7 names `hostmaster` as the mailbox
for DNS. A dot in the local part of RNAME is escaped as `\.` (RFC 1035 section 8).

### The serial (RFC 1982)

A new serial must be larger than the old one by RFC 1982 arithmetic. In practice that means a step of
at least 1 and less than 2^31.

| Scheme      | Next serial                                                      |
| ----------- | ---------------------------------------------------------------- |
| `increment` | The old serial plus 1                                            |
| `unixtime`  | The current Unix time where it is ahead of the old serial, or the old serial plus 1 |
| `date`      | `YYYYMMDD00` for today in UTC where it is ahead of the old serial, or the old serial plus 1 |

"Ahead" is RFC 1982 arithmetic, not the order of plain numbers. The clock value is ahead of the old
serial where the difference, modulo 2^32, is between 1 and 2^31 - 1. A clock value further away is not
ahead, even where it is a larger number. Take an old serial of 4294967295 and a Unix time of
2147483648: the time is a smaller serial under RFC 1982, so the scheme writes 0, the old serial plus 1.

The fallback "the old serial plus 1" keeps every scheme correct after the first change of a day.
For `date`, the 101st change of a day passes the two digits of the counter, and its serial reads as a
later date, which can be no date at all, such as `2026103200` on the 31st of October. The serial is
still correct, and the date it shows runs ahead. A zone with many updates a day keeps `increment`,
and the manual says so.

A serial is a 32-bit number, and plus 1 wraps from 4294967295 to 0, which RFC 1982 reads as larger.

## Design

### The table in `server.toml`

```toml
[zones]
default_ttl = 3600               # a record that the API adds without a lifetime
ns_ttl = 86400                   # an NS set that the server writes; default_ttl without it
serial = "increment"             # "increment", "unixtime" or "date"
name_server = "ns1.example.net"  # MNAME and the NS set of a created zone
responsible = "hostmaster"       # RNAME: a local part, or a whole address
soa_ttl = 3600
refresh = 3600
retry = 900
expire = 1209600
minimum = 300
query_from = ["0.0.0.0/0", "::/0"]
```

| Setting       | Default              | Because                                                           |
| ------------- | -------------------- | ----------------------------------------------------------------- |
| `default_ttl` | 3600                 | An hour is the common lifetime of a record that rarely changes   |
| `ns_ttl`      | `default_ttl`        | Without it, every server of today writes the same zones          |
| `serial`      | `increment`          | It never runs ahead of a date, whatever the number of changes    |
| `name_server` | none                 | No value is right for every network. See below                    |
| `responsible` | `hostmaster`         | RFC 2142 section 7                                               |
| `soa_ttl`     | 3600                 | The lifetime of the SOA record itself                            |
| `refresh`     | 3600                 | NOTIFY of phase 12 carries a change at once. This is the fallback |
| `retry`       | 900                  | A quarter of the refresh                                          |
| `expire`      | 1209600 (two weeks)  | The low end of RFC 1912 section 2.2                               |
| `minimum`     | 300                  | A name that a DHCP server adds later is not hidden for an hour    |
| `query_from`  | every address        | A public zone answers everybody. A private one narrows it         |

A `responsible` value without `@` is a local part, and the zone's apex completes it:
`hostmaster.example.com.`. A value with `@` is a whole address, and its local part keeps its dots
escaped.

A local part is a dot-atom of ASCII (RFC 5322 section 3.2.3): letters, digits and the signs of
`atext`, joined by single dots, 63 bytes at most, because it becomes one label of RNAME. A quoted
local part, a space and a mailbox outside ASCII are refused rather than escaped. RNAME is a domain
name, and a mailbox such as `"john doe"@example.com` has no plain form in one. An address with a
second `@`, an empty side, or a domain that is not a name is refused as well. The RNAME of a local
part depends on the apex, so `Responsible::rname` answers `None` where the two pass 255 bytes, and
the route that creates a zone refuses that.

`name_server` has no default. `POST /api/zones` without it, and without the setting, is refused with a
problem that names both. The value of `tls_server_name` is a host name of this server. It is not the
name of a name server in every network, and a wrong NS set breaks a public zone.

What is built: `ZoneDefaults::new_zone_text` writes the `records.zone` of a new primary, which the
route of `07-zone-types.md` puts in its `Batch`. It writes `$TTL` of `default_ttl`, the SOA with
its own lifetime `soa_ttl`, an NS set of one name server, and the A and AAAA records of that server
where it is inside the zone. The NS line states `ns_ttl` where the table names one, and else no
lifetime, so it takes `$TTL` and is the line of before the key
(`11-console-parity/01-zone-editing.md`, "The lifetime of an NS set"). The name server of the request wins over the table. The addresses come
as `&[IpAddr]`, and the route maps its body to them. The first serial is `serial.next(0, now)`, the
step of the scheme from 0: 1 under `increment`, today's `YYYYMMDD00` under `date`, and the time
under `unixtime`. The scheme is the one of the request, and else the one of the table. The request
names it in `serial`, which the route also writes into `zone.toml`
(`11-console-parity/01-zone-editing.md`, "A new zone takes its serial scheme"). Every name is written absolute with its escapes, and a test reads the text back
through the reader of `records.zone`.

`NewZoneError` names seven refusals:

- no name server in the request or the table;
- a name server that is no host name: the root, an address, a wildcard, or a label of other signs
  than letters, digits and hyphens. The name of a request goes through the checks of
  `zones.name_server`, so the NS set never names a wildcard;
- more than `MAX_ADDRESSES` (16) addresses. `POST /api/zones` checks the bound before the id, the
  names and the defaults, and `new_zone_text` checks it again before anything reads the list;
- a name server inside the zone, the apex included, with no address;
- an address for a name server outside the zone, which would be data outside it;
- an address named twice, found with a set;
- an RNAME past 255 bytes.

The route turns each into a problem. A zone at the root gets the RNAME `hostmaster.`, the local
part alone. Review found the request's name server unchecked, no bound on the addresses, and
`hostmaster..` at the root.

The manual page of `server.toml` lists the table, and its test holds it to `raw.rs`.

### The keys in `zone.toml`

`default_ttl`, `ns_ttl`, `serial` and `query_from` can stand in `zone.toml` as well, and the value
there wins.
The SOA fields belong to the SOA record in `records.zone` once the zone exists, so they have no key in
`zone.toml`.

What is built: `zones::overrides_of` reads the four keys into `zone::Overrides`, each `None` where
the file writes none. Each key is held to the bound of the table: `default_ttl` and `ns_ttl` to
2^31 - 1,
`serial` to the three words through `zone_defaults::serial_of`, and `query_from` through the reader
of `allow_recursion`. A stub takes none of them, and `tadoru config validate` of a `zone.toml`
refuses what the read refuses. `Zone::with_overrides` carries them, and an update, a replay and a
stop keep them, beside the policy. The update path reads `serial` of the zone ahead of the table.
The record change of `07-zone-types.md` reads `default_ttl` and `ns_ttl`: a new set with no
lifetime takes `default_ttl` of the zone, else of the table, and a new NS set takes `ns_ttl` of the
zone, else of the table, else that `default_ttl` (`zone::AddLifetimes`, ADR-334 point 9).

### The scheme in code

```rust
/// How the server moves the serial of a zone.
pub enum SerialScheme {
    Increment,
    UnixTime,
    Date,
}

impl SerialScheme {
    /// The serial after `old`, at `now`. Always larger than `old` by RFC 1982 arithmetic.
    pub fn next(self, old: u32, now: SystemTime) -> u32;
}
```

It lives in `zone`, beside the update, because `Zone::update` calls it (`05-dynamic-updates.md`). A
property test holds `next` to the rule for every scheme, every old serial and every time.

What is built (`crates/zone/src/serial.rs`):

- `SerialScheme` derives `Default` as `Increment`, the default of the table.
- `UnixTime` reads the seconds since 1970 modulo 2^32, the space of a serial. `Date` reads the day in
  UTC with the `civil_from_days` of Howard Hinnant, which `config` holds as well for its moments.
  `config` depends on `zone`, a civil date is no part of the API of `zone`, and `zone` depends on
  `dns-proto` alone, so the function is in both crates. A year past 4294 does not fit
  in `YYYYMMDD00`, and its value wraps like any serial. A time before 1970 reads as 1970-01-01. The
  day count is an `i64`, so a time of any `u64` of seconds reads as its own day.
- `is_ahead` is the comparison of RFC 1982 section 3.2, and a distance of exactly 2^31 is not ahead.
  It is the third such comparison in the workspace, beside `SerialTime` of `resolver` and the spans
  of `cache`. A serial type in `dns-proto` that all three share waits for phase 12, where the
  transfer of a zone compares serials too.
- The property test checks the edges of the space and a million pairs of a seeded generator, because
  every old serial times every time is too many to check one by one. Each pair also tries a time
  near the edges of the order. It checks each result against the value of its scheme, with its own
  comparison of RFC 1982, and not against `is_ahead`. The day of `Date` is counted in the test, and
  the civil date is checked against its inverse. Literal dates hold the turn at midnight UTC.

The scheme moves the serial for every change that the server makes: an update, a record change
through the API, an aging sweep, an ACME challenge, a rollback and `thaw --serial-bump`. A hand edit
keeps the serial that the operator wrote.

What is built: the update, the ACME record of DNS-01, which goes through the path of an update,
`thaw --serial-bump` and a rollback are the producers so far. The thaw reads the scheme of the zone,
and else of `[zones]` of the running revision, at the time of the thaw.
`ConfigManager::apply_update` reads the scheme from `[zones]` in the snapshot that the active
generation published, once per update, so a generation that changes `serial` counts from the next
update with no restart. It reads the time of the serial under the lock of the applier, from the
clock that `submit_update_while` takes, and not the moment the update arrived, which the ledger
keeps. An update that waited for the lock across a midnight gets the new date. A transaction records
its serial before and after, and the replay of the start checks them and computes none, so a scheme
changed later does not change what a journal replays to. Each later producer reads the scheme the
same way. The key of `zone.toml` adds the value of the zone in front of the table.

A rollback moves the serial of each zone that it puts back behind a serial that the zone serves now
(`command/rollback.rs`). The served serials are those that a secondary can hold:

- the serial of the zone in the live snapshot, whatever revision it serves, and of a stopped zone,
  which keeps the SOA of its files
- the serial of the files of the running revision
- the serial after the last whole transaction of the journal of the zone

The rollback reads those files zone by zone, each file against the record of the revision, so a
damaged file hides no other zone. The journal counts only where the record of the running revision
marks that journal and does not list the zone as unmarked. It is read up to its first frame that
does not read, so a torn end hides no whole transaction before it. The apex of the running revision
comes from its `zone.toml` alone, against the record. Where that file does not read, the journal is
of no known zone and gives no serial. The new serial is the next one after the served serial that is
ahead of the others by RFC 1982. It comes from the scheme of the zone in the revision put back: its
`zone.toml`, and else its `[zones]`, at the time of the rollback. Only the SOA line of
`records.zone` changes, through `Document::apply`, as for `thaw --serial-bump`. Where an `$INCLUDE`
line splits the text, the file is the export of the zone with the serial moved, with a warning.

The serial put back stays where it is ahead of every served serial, and where it is the served
serial with the same records. It also stays, with a warning, in four cases:

- no served serial is ahead of the others
- the next serial is not ahead of each served serial
- the apex in the `zone.toml` of the running revision differs from the apex put back
- the text with the new serial, or the export, passes the bound of one file or of the whole
  configuration

The warnings go to the log before the generation is active, so a crash past the flip keeps them. A
serial never refuses a rollback, because a rollback is the way out of a bad revision. This is case
A. A zone that the running revision does not hold, such as one deleted since, keeps the serial of
the revision put back. It is case B, with a zone whose apex changed, a journal that a cut or a
remake replaced, and every zone after a restore.

Phase 12 closes case B with the serial witness of
[The Serial Witness](../12-zone-replication/01-serial-witness.md), where the process holds it
(ADR-194 Decision 7, ADR-304), since its task 11 makes every writer of a journal write the row.
The rollback counts from the row of the apex that it puts back, and from every zone that serves
that apex now, whatever its id. A zone deleted since, a zone whose apex changed, and a journal that
a cut or a remake replaced all count from that row, and so does an update of a zone deleted since,
of any id. The zones of a restore are task 17 of that file. Where no serial is ahead of every served serial, or the
text cannot take the serial, the zone stops until a restart in place of the warning. A command of
the command line with the server stopped holds no witness, and keeps the rule above. The next
start judges each zone against the row.

### `query_from`

A question whose name a primary zone holds is answered only for a client whose address is in the
`query_from` of that zone. Any other client gets REFUSED. Over UDP the answer carries no Extended
DNS Error, the same as the refusal of recursion. With code 18 over UDP, a stranger tells a name of a
narrowed zone from a name outside every zone. The stranger then learns which private zones exist. Over a
connection, where the address is proven, the answer carries code 18, "Prohibited".
The check runs after the zone is found, in `answer_in_zone`, so a name outside every zone is not
affected.

The list covers every answer of the zone: data, NODATA, NXDOMAIN and referrals. It does not cover a
stub zone, because the recursion list already decides who resolves through it. It does not cover the
built-in zones of `11-first-deploy-safety.md`, which answer everybody with the same empty data.

The address is the address of the client model, as for the recursion list. The PROXY protocol and the
DoH header count where the server trusts them.

`query_from` hides data, and not every trace of it. The rebinding check reads every zone without a
client in view. A client that has recursion and is outside the list of a zone can publish an alias
of its own into that zone. SERVFAIL against an answer then tells it whether a name there holds a
private address. The manual says so. A zone whose names must stay unknown to a client needs that
client off the recursion list as well.

A local CNAME chase into another zone checks that zone as well. Take a client that has the right to ask
`a.example.com` and not `b.internal.example.com`. It gets the alias, and REFUSED for the rest of the
chain. It never gets the data of the zone that it has no right to ask.

What is built: `pipeline::Settings::zone_query_from` carries `query_from` of `[zones]`, and the
binary fills it per generation, so a change counts from the next query. `answer_in_zone` checks it
at the top of each turn of its chase loop, for each zone of the chain, ahead of the test of a
stopped zone, so a refusal says nothing about the state of a zone. A zone that this build serves
itself and a lookup of the server itself, for the flattening of an ANAME, are not checked. The
pipeline's `Origin::Client` carries the transport beside the address for code 18.
`Answer::refused_in_zone` writes the refusal in the shape of the refusal of recursion: AA clear, and
no records but the aliases of a chase that led there, which stay true. Each refusal moves
`dns_refused_total{reason="zone"}`. The list is not part of the identity of the cache, because
local zones answer before the cache is read.

A client outside the list, with recursion or without, gets REFUSED for a name of the zone, as the
plan above says, with two exceptions. They are two routes past the zones of the operator, in the
order of `Policy::route`: a `[[forward]]` that covers the name, then a built-in zone that covers it.

- A forward is work done for the client. A client that this server does not resolve for gets the
  refusal of `decide` there, in its shape, from `Answer::refused_in_zone`, as on a server without the
  zone. A client that it resolves for is asked about at the forward, with RD as it set it.
- A built-in zone answers anybody: `home.arpa` or `test` above a zone of the operator, or a private
  reverse range whose apex the operator's zone holds. `Settings::zones` leaves out a built-in zone
  that an operator's zone of the same apex shadows. So the binary hands the built-in zones alone, as
  `Settings::built_in_zones`, under the `local_zones` of the revision.

No other name of a narrowed zone is asked about anywhere: not at the forwarders, and not by the
walk from the root, also for a client with recursion and for a name below a cut or a DS question at
it. The names of a private zone then stay inside the network. A client with recursion can learn that
the zone exists, because its names get REFUSED where other names get an answer, and the manual says
so. Review found a REFUSED under `home.arpa` that told which names held a zone, and then a built-in
zone answering ahead of a forward. A wider fix sent every name of the zone to the forwarders for a
client with recursion, and the maintainer chose to keep the names inside. A zone of the operator
above a narrowed zone does not answer for it either, even where the client may ask that zone: the
names of the narrowed zone stay its own, and the client gets REFUSED.

Each zone reads its own list from `zone.toml`, and else the list of `[zones]`, in `answer_in_zone`
and in `update::zone_verdict`. So a chase from a zone that the client may ask into one that it may
not stops at that zone, with the aliases before it and AA clear, from `Answer::refused_in_zone`.

An ANAME is the one path that the check of a client does not cover, because the flattening task
asks as the server. So `cross_file::no_aname_target_is_narrower_than_its_owner` refuses a set where
the target of an ANAME, or a zone that its local chain reads through a CNAME or a DNAME
(`Zones::zones_on_chain`), has a list that does not cover the list of the owner's zone
(`03-aname.md`). A network covers another where it holds it whole, so a list split into smaller
networks is still refused, which errs on the side of the narrowed zone.

The update path reads the same list. In `update::zone_verdict`, a sender outside it is no sender
that a rule names, so it gets the REFUSED of a stranger at the apex and below it, with no code 18,
no NOTAUTH and no result of a prerequisite (`05-dynamic-updates.md`). The command applier reads the
list again under its lock, in `policy_refusal`, because a generation can narrow it while the update
waits in the queue. The readers of the journals before the row, the remake and the replays of the
held zones, ask the same function, so a refused update reads and writes nothing. Its REFUSED carries
no code, as a stranger's does.

Where a zone of the operator holds the cut of a lower zone of the operator, a DS question at the
apex of the lower zone goes to the upper zone. The upper zone holds the DS set at its cut (RFC 4035
section 5), so the set is its data. But a zone above a narrowed zone does not answer for it. The DS
set, or its absence, tells whether the lower zone is signed. So `Policy::may_ask` answers such a
question from the upper zone only to a client inside both lists. Any other client takes the path
of a client outside the list: a `[[forward]]` that covers the name, then a built-in zone that
covers it, and otherwise REFUSED. A DS question for `home.arpa` with DO set takes the ordinary
upstream route before any zone is chosen (RFC 8375). Review found the list of the zone above
deciding alone.

For a client with recursion, the blocking test still answers before the zone, as it does for every
zone. A blocked
name, the canary name and the Private Relay names inside a narrowed zone get their answer from the
lists. The manual says so.

### What this file takes from each RFC

The RFC index lists these rows as `partial`, and this section is their owner for phase 09.

- [RFC 1982](https://datatracker.ietf.org/doc/html/rfc1982): the addition of section 3.1 and the
  comparison of section 3.2, for the three schemes and for the update. Both are built, in
  `zone::serial`. A distance of exactly 2^31 is not ahead, where section 3.2 leaves it undefined.
  The resolver and the cache keep comparisons of their own, and phase 12 uses the same rules for a
  transfer.
- [RFC 1912](https://datatracker.ietf.org/doc/html/rfc1912): only the values of the SOA in section
  2.2, as the defaults of the table. The rest of the RFC is advice on the content of a zone, which
  this file does not check. The table holds the SOA timers to 2^31 - 1, where the field holds 32
  bits. That is a choice of this file, so that one bound covers every time of the table.
- [RFC 2142](https://datatracker.ietf.org/doc/html/rfc2142): only the `hostmaster` of section 7, as
  the default of `responsible`. The server does not check that the mailbox takes mail.
- [RFC 5322](https://datatracker.ietf.org/doc/html/rfc5322): only the dot-atom of section 3.2.3, as
  the form of a local part. A quoted local part and a mailbox outside ASCII are refused, where the
  RFC allows the first and RFC 6531 the second, because RNAME has no plain form for them.
- [RFC 2308](https://datatracker.ietf.org/doc/html/rfc2308) section 4: the `minimum` of the table is
  the field that sets the lifetime of a negative answer from a zone that the API creates.

## Tasks

- [x] `[zones]` in `server.toml`, read and checked by `config`, with each value bounded: lifetimes up
      to 2^31 - 1 (RFC 2181 section 8), `refresh` at least 60, `expire` at least `refresh` plus
      `retry`.
- [x] `responsible` as a local part or as a whole address, written as an RNAME with its escapes.
- [x] `default_ttl`, `serial` and `query_from` in `zone.toml`, winning over the table, and the
      update reads `serial` of the zone in front of the table. With the key, the chase into another
      zone meets the `query_from` of that zone, and its test comes here. The refusal of an ANAME
      whose target is in a narrower zone comes with it (`03-aname.md`).
- [x] `SerialScheme` and `next`, with a property test.
- [x] An update moves the serial by the scheme of `[zones]`.
- [x] The producers that exist move the serial by the scheme of their zone: the ACME record of
      `09-acme-dns01.md` through the path of an update, and `thaw --serial-bump` of
      `06-freeze-thaw.md`. A checkpoint and a freeze change no record, and keep the serial of the
      head.
- [x] A record change and the turning of a record off or on through the record route move the
      serial by the scheme (task 6 of the record change of `07-zone-types.md`, ADR-095). As built,
      `a_change_lands_under_each_scheme_of_the_serial` holds the change that adds records. The test
      `a_turning_off_and_on_lands_under_each_scheme_of_the_serial` holds an add, a turn off, a turn
      on, a second turn off and a remove of the record turned off. Both run under `increment`,
      `unixtime` and `date`. Each checks the serial of the answer, the SOA served, the serials of
      the journal frame and the serial after a start. Under `unixtime`, a change at the clock of the serial gives the serial plus 1. Under `date`, a
      second change on a day takes the next number of that day. The code needed no change.
- [ ] An aging sweep moves the serial by the scheme, and a transaction of time changes alone keeps
      it (aging A4 and A6b of `10-dynamic-updates-later.md`, ADR-156).
      (Parked with aging A6a, because it needs the sweep of A6b.)
- [x] A rollback moves the serial forward from the serials that the zone serves now, by the scheme
      of the zone, for each zone that the running revision holds (case A). A serial never refuses
      it: a text that `$INCLUDE` splits is written whole, and a serial that no step can order, or
      whose text does not fit, stays with a warning.
- [ ] Case B: the serial of a zone that a rollback brings back after the running revision deleted
      it, of a zone whose apex changed under its id or whose journal a cut or a remake replaced, and
      of every zone after a restore, ahead of the highest serial that it served (needs task 17 of
      [The Serial Witness](../12-zone-replication/01-serial-witness.md)). Task 10 there counts
      from the row of the apex and from what serves it now (ADR-304), and task 11 writes the serial
      of each update into the row, so every case but the restore is built. The restore is its task
      17.
- [x] The text of a new zone from the defaults, the SOA and the NS set, with its refusals: no name
      server, and a `name_server` inside the new zone without its address in the request. BIND
      refuses to load a primary zone whose in-zone server has no address.
- [x] `POST /api/zones` writes that text, and turns each refusal into a problem.
- [x] `query_from` of `[zones]` in `answer_in_zone`, for each zone of a chase, with REFUSED and
      code 18 over a connection alone. The test of the chase into another zone moved to the task
      of `zone.toml` above.
- [x] `manual/configuration.md` and `manual/zones.md`: the table, the schemes, the note on `date`
      for a busy zone, and `query_from` for a private zone on a public listener.
- [x] `docs/00-project/03-rfc-index.md`: RFC 1982 and RFC 2142 gain rows, or their rows say what this
      file uses. RFC 1912 and RFC 5322 gain rows too, and RFC 2308 names phase 09.
      `manual/rfcs.md` gets the same change for the operator, without RFC 5322.

## Testing

- **A created zone gets the defaults.** `POST /api/zones` with a name alone, under a table with a name
  server, gives a SOA and an NS set with those values.
- **A name server inside the new zone without an address is refused** by the route, and one with an
  address in the request gives an A record beside the NS set.
- **A zone without a name server is refused** by the route, and the problem names both places.
- **`responsible` writes RNAME.** `first.last@example.com` gives `first\.last.example.com.`.
- **`date` gives today.** The first change of a day on a zone with yesterday's serial gives
  `YYYYMMDD00` for today, and the second gives `YYYYMMDD01`.
- **`date` after a hundred changes**: the 101st change of a day runs into the next numbers, which
  can be no date, and is still larger.
- **`increment` wraps** from 4294967295 to 0.
- **`unixtime` stays larger** than an old serial that is ahead of the clock.
- **A clock more than half the space ahead is not used.** An old serial of 4294967295 and a time of
  2147483648 give 0.
- **The property test covers wrap-around**: for every scheme, every old serial and every time, `next`
  is ahead of the old serial by RFC 1982 arithmetic.
- **The refusal of `query_from` over UDP looks like the refusal of recursion**: REFUSED with no
  Extended DNS Error.
- **A client outside `query_from` gets REFUSED** for a name of the zone, and an answer for a name
  outside every zone.
- **The chase stops at a zone that the client has no right to ask.**
- **The value in `zone.toml` wins** over the table.
- **A new scheme counts from the next update**, with no restart, and the start replays the serials
  that the journal recorded under the scheme of their time.

## References

- `07-zone-types.md` - `POST /api/zones`, which uses the defaults.
- `05-dynamic-updates.md` - the update, which moves the serial.
- `04-blocking-and-first-deploy/11-first-deploy-safety.md` - the recursion list, which this list
  stands beside.
- [RFC 1035](https://datatracker.ietf.org/doc/html/rfc1035) section 3.3.13 - the SOA.
- [RFC 1912](https://datatracker.ietf.org/doc/html/rfc1912) section 2.2 - the values of a SOA.
- [RFC 1982](https://datatracker.ietf.org/doc/html/rfc1982) - serial arithmetic.
- [RFC 2142](https://datatracker.ietf.org/doc/html/rfc2142) section 7 - `hostmaster`.
- [RFC 2308](https://datatracker.ietf.org/doc/html/rfc2308) section 4 - the minimum field.
