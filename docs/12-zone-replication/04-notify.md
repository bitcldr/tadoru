# Zone Change Notification (NOTIFY)

Tracked in [#571](https://github.com/bitcldr/tadoru/issues/571).

## What

When a zone changes, this server tells its secondaries at once. Each of them gets a NOTIFY message,
as [RFC 1996](https://datatracker.ietf.org/doc/html/rfc1996) defines it. The secondary then asks for
the SOA record of the zone, and transfers the zone. Without NOTIFY, a secondary learns of a change
only at the refresh time of the zone, one hour by default.

A zone names the secondaries to notify in its notify list: `notify` in `zone.toml`, or `notify` in
`[zones]` of `server.toml` for every zone that names none. No list is the default, so a default
install sends nothing.

This feature also designs the other side: what this server does with a NOTIFY that it gets, and the
networks that can send one (`notify_from`). That side needs a secondary zone, so its code waits for
`09-secondary-zone-types.md`.

## Why

- The first exit criterion of the phase is a BIND secondary that stays in sync through AXFR, IXFR
  and NOTIFY. `02-axfr.md` and `03-ixfr.md` give the transfer. Only NOTIFY makes it prompt.
- A zone that DHCP or an ACME client updates changes many times a day. With the refresh of one
  hour, a secondary answers with old records for up to an hour after each change.
- The DNS-01 wait of ACME asks every name server of a zone for the new record
  (`09-authoritative-zones/09-acme-dns01.md`). It waits at most 5 minutes. A secondary that only
  polls fails that wait, and a secondary that gets a NOTIFY passes it in seconds.
- The second exit criterion is this server as a secondary of BIND. BIND notifies its secondaries,
  so the secondary side needs a reader of a NOTIFY and a rule of who can send one.

## Spec

### Terms (RFC 1996 section 2.1)

| Term           | Meaning                                                                         |
| -------------- | ------------------------------------------------------------------------------- |
| Primary        | The server at the root of the transfers of a zone. The SOA MNAME names it. The RFC says "primary master" |
| Secondary      | A server that copies the zone by transfer. The RFC says "slave"                 |
| Notify set     | The servers to notify of a change. The RFC default is the servers of the NS set, less the one that the SOA MNAME names. An implementation can let an operator replace or extend it |

### The message (RFC 1996 sections 3.1 to 3.3, 3.7 to 3.9 and 4.5)

A NOTIFY uses the DNS message format with opcode 4. A request has QR 0, and its response has QR 1.

| Field     | Request                                       | Response (section 4.7)                |
| --------- | --------------------------------------------- | ------------------------------------- |
| ID        | New                                           | The ID of the request                 |
| QR        | 0                                             | 1                                     |
| OPCODE    | 4, NOTIFY                                     | 4                                     |
| AA        | 1                                             | 1, or 0 in an error reply             |
| RCODE     | NOERROR                                       | The code of the secondary             |
| QDCOUNT   | 1: the apex of the zone, type SOA, class IN   | 1, the same question                  |
| ANCOUNT   | 0, or 1 with the SOA of the zone as a hint    | 0                                     |
| NSCOUNT   | 0                                             | 0                                     |
| ARCOUNT   | 0                                             | 0                                     |

The rules:

- Every field that the RFC does not describe is zero (section 3.2).
- The answer section, where it is there, is "an unsecure hint" at the new SOA (section 3.7). A
  secondary can read an equal hint as "nothing to do". It must never use the hint to change its
  data, to start a transfer or to change its timers (section 3.8).
- A sender sets NSCOUNT and ARCOUNT to 0. A reader ignores the authority and additional sections,
  but not the whole message (section 3.9). TSIG later puts a record in the additional section
  (`05-tsig.md`).
- The response carries no useful data. Its arrival tells the primary that the secondary has the
  NOTIFY (section 3.3).

### Transport and retries (RFC 1996 sections 3.4 to 3.6)

- A NOTIFY goes over UDP, unless the primary has a reason for TCP, such as a firewall that lets
  only TCP through, or a hint too large for a datagram (section 3.4).
- Over UDP, the primary sends the request again until one of three things happens (section 3.6):
  - Too many copies went out. That is a timeout.
  - An ICMP message says that the port is unreachable.
  - A response arrives with the same ID and question, from the address and the port that the
    request went to.
- The RFC suggests an interval of 60 seconds and at most 5 retransmissions, as settings of the
  operator. Additive or exponential backoff is reasonable (section 3.6, note).
- A secondary that does not implement NOTIFY answers NOTIMP. The primary then treats the
  transaction as complete for that secondary (section 3.12).

### When a primary sends (RFC 1996 sections 3.1, 4.1, 4.3 and 4.6)

- After it updates the records of a zone that a secondary can be interested in (section 3.1). The
  only defined event is a change of the SOA (section 3.11).
- At its start, for each zone, which the RFC calls reasonable (section 4.1).
- A primary can wait a random time before each NOTIFY, so that many secondaries do not transfer at
  once. The wait must never be longer than the SOA REFRESH of the zone (section 4.3).
- A secondary that is also a primary of other servers sends NOTIFY too, after its own transfer
  (sections 4.2 and 4.6).

### What a secondary does (RFC 1996 sections 3.10, 3.11, 4.4 and 4.7)

- It ignores a NOTIFY from a host that is not a known primary of the zone, and it logs an error
  (section 3.10). A primary with several addresses must therefore send from the one that the
  secondary knows.
- A NOTIFY of the SOA starts at once what the refresh time of the zone starts. The secondary asks
  for the SOA, and transfers the zone where the serial moved ahead (section 3.11).
- It asks the primary that sent the NOTIFY first, not the others in turn (section 3.11, note).
- While a check that a NOTIFY began runs, it defers each later NOTIFY of the same zone, so several
  copies do not pummel the primary (section 4.4).
- It answers with the request, QR set, and the same ID (section 4.7).

### Security (RFC 1996 section 5)

- A NOTIFY with a forged source address can make a secondary send SOA queries to its primaries. It
  is a mild denial of service where it comes often.
- A forged TCP exchange can time an SOA query, and a forged UDP answer can then force a transfer.

## Design

### What lands here, and what waits

| Part                                                                     | Where                          |
| ------------------------------------------------------------------------ | ------------------------------ |
| The writer of a NOTIFY, the check of its reply, the reader of a request  | This one, `dns-proto`, now     |
| The notify list of a zone and of `[zones]`, its checks and its warnings  | This one, `config` and `zone`, now |
| The round of one NOTIFY to one secondary, over UDP                       | This one, `resolver`, now      |
| The plan of the rounds and the task that runs them                       | This one, `tadoru`, now        |
| The start of the task in the binary                                      | This one, `tadoru`, now (it came after the task of `02-axfr.md` that opens zone transfers) |
| The answer to a NOTIFY that this server gets, and `notify_from`          | This one, after `09-secondary-zone-types.md` |
| The refresh that a NOTIFY starts on a secondary                          | `09-secondary-zone-types.md`, with the contract of "The receiving side" |
| A signed NOTIFY and its signed reply                                     | `05-tsig.md`                   |
| Which node of a cluster notifies                                         | Phase 14                       |

**The gate (ADR-313).** The binary started the task that sends NOTIFY only after the task of
`02-axfr.md` that opened zone transfers. A NOTIFY asks a secondary to transfer, and the listeners
refused every transfer before that. A NOTIFY also names a serial, and the serial witness holds the
serials of the binary only from that task (ADR-191). So until the task "open NOTIFY in the binary",
the binary read and checked each list, and sent nothing. Three files said so, with the words "This
release reads and checks the list, and sends no NOTIFY yet": `raw.rs`, the default `server.toml` and
`manual/configuration.md`. The code of the round, the plan and the task landed before that, and ran
in tests alone. The gate opened with the task "open NOTIFY in the binary", and those words are gone
from the three files.

Until `09-secondary-zone-types.md`, a NOTIFY that this server gets keeps the answer of today:
NOTIMP, from the opcode check of `DnsService::decide`. RFC 1996 section 3.12 names that answer for
a server with no use for it, and a primary then stops its retries.

### The crates

No crate is added, and no dependency rule changes.

| Crate       | Gains                                                                                    |
| ----------- | ---------------------------------------------------------------------------------------- |
| `dns-proto` | `notify`: `Notify`, the request that this server writes, its reply check, and `Received`, the reader of a request. The fuzz target `notify_read` |
| `zone`      | `NotifyTargets`, `Overrides::with_notify` and `Overrides::notify`                        |
| `config`    | `notify` in `[zones]` and in `zone.toml`, its checks and its warnings. `Live::zones_changed` |
| `resolver`  | `UpstreamClient::exchange_notify`: one round to one secondary                            |
| `tadoru`    | `notify.rs`: the plan of the rounds (`Rounds`), the task, the log lines and the metrics |
| `pipeline`  | `DnsService::transfer_places`, the places of a transfer that an address and its prefix hold now. The answer to a NOTIFY, after `09-secondary-zone-types.md` |

`dns-proto` stays the wire format, with no IO. `resolver` already holds every outbound client of
this server: the walk, the forwarders, the refresh of a learned stub and the DNS-01 wait. So a
NOTIFY goes out under the rules of every other query of this server (ADR-313). It takes no port of
the `exclude_ports` of `node.toml`, and it counts against the socket budget of the run. `server`
does not change. It holds the inbound listeners alone.

The source address is the one difference. Where the source address of a query went away, the query
falls back to an address that the system picks (`bind_ephemeral`). A secondary checks the source of
a NOTIFY against its primaries (RFC 1996 section 3.10), so a NOTIFY from another address is refused
or ignored. So a NOTIFY never falls back from an address that the operator named. The source rule
of a NOTIFY (ADR-313, NT1P-002, R-NT-003):

Where `outbound_addresses` is empty, the system picks the source address, as for every query of this
server. Where it names addresses, the source is the first of them in the family of the target. Where
it names none of that family, the round fails, and no datagram goes out. Where that address cannot
be bound, the round fails with no fall back, and no datagram goes out.

A warning of the revision names a target of a family that a list with addresses does not name ("The
warnings of a revision").

The resolver client sends only standard queries, and every part of its exchange assumes one: the
case of the name, the retry without an OPT record, the retry over TCP after a truncated answer. So
`exchange_notify` is a method of its own. It shares the rule of the ports and the socket budget
(`Local`). It binds through `bind_exact`, a sibling of `bind_ephemeral` with no fall back.

### The notify list (ADR-313)

A notify list is the set of servers that a zone notifies. It stands in two places:

```toml
# server.toml: the secondaries of every zone that names no list of its own
[zones]
notify = ["192.0.2.53", "[2001:db8::53]:5300"]

# zones/example-com/zone.toml: this zone notifies one server, in place of the list of [zones]
name = "example.com"
notify = ["192.0.2.53"]

# zones/lab/zone.toml: this zone notifies nobody, whatever the list of [zones]
name = "lab.example.com"
notify = []
```

The rules:

- No list, no NOTIFY. A server with no `notify` anywhere sends no NOTIFY to any address.
- `notify` of `zone.toml` replaces `notify` of `[zones]` whole, as `query_from` does. A key that is
  there names the list of the zone, and `notify = []` names an empty one. A key that is not there
  gives the zone the list of `[zones]`.
- A list holds at most 16 entries, `NotifyTargets::MAX_TARGETS`. Each entry is an address, with a
  port after it or without one for 53, in the form of `primaries` of a stub zone: `192.0.2.53`,
  `192.0.2.53:5300`, `2001:db8::53` or `[2001:db8::53]:5300`.
- The check refuses an entry that is no target: the unspecified address, a multicast address, the
  broadcast address `255.255.255.255`, port zero, a scheme such as `tls://`, and an entry that the
  list already holds. A loopback address is a target, because a test or a secondary on the same
  machine listens there. An IPv4 address in its IPv6 form reads as IPv4.
- A refusal names the entry by its place, as `notify[1]` or `zones.notify[1]`.
  `manual/troubleshooting.md` has each message.
- The list stands on a primary alone. A stub zone refuses `notify`, with the message that names a
  key of a primary, as for `query_from`. `09-secondary-zone-types.md` must let a secondary take
  one, and send after each transfer that moves its serial (RFC 1996 section 4.6, "Carried to later
  features").
- The list holds addresses, and never the names of the NS set (ADR-313). The RFC default, the NS
  set less the MNAME, is not built. So no record of a zone, and no dynamic update that changes an
  NS record, can choose where this server sends a datagram.

The list is a list of strings, not an array of tables. So `PATCH /api/server` writes
`zones.notify`, and `PATCH /api/zones/{id}` writes `notify`, as one key each, as they write
`query_from`. ADR-092 and its `[[...]]` blocks do not apply. A list and `[]` write the key, and
`null` takes it out, so the zone takes the list of `[zones]` again. That is the same meaning that
ADR-310 gives the rules of a transfer: an empty list names nobody, and `null` gives back the
default.

The type is `zone::NotifyTargets`: a list of `SocketAddr`, canonical, each once, at most 16. It is
built only through `NotifyTargets::new(Vec<SocketAddr>) -> Option<Self>`, which refuses a list past
the bound or with an entry twice. `zone::Overrides` holds the list of `zone.toml` beside the rules
of a transfer, with the names of `with_transfer` and `transfer`:
`Overrides::with_notify(self, Option<NotifyTargets>)` and
`Overrides::notify(&self) -> Option<&NotifyTargets>`. `config::ZoneDefaults`
holds the list of `[zones]`, empty by default. `config::notify::targets_of(zone, defaults)` gives
the list that a zone notifies.

### The warnings of a revision

The check of a revision warns in three cases, and refuses none. It logs them with the warnings of
the transfer rules (`02-axfr.md`), under the same bound of 64 lines a revision.

| Case                                                                         | Warning                                                         |
| ---------------------------------------------------------------------------- | --------------------------------------------------------------- |
| A target whose address no `[[transfer.allow]]` rule of the zone allows, or that the `query_from` of the zone leaves out | zone `<id>` notifies `<targets>`, and its transfer rules or its query_from refuse them |
| A zone that holds an ANAME and notifies                                     | zone `<id>` holds an ANAME, which no transfer carries, so it sends no NOTIFY |
| A target of a family that a list of `outbound_addresses` of `node.toml` with addresses does not name | zone `<id>` notifies `<targets>`, and outbound_addresses names no IPv4 (IPv6) address, so no NOTIFY goes there |

A secondary can transfer from another address than the one that it listens on, so the first case is
a warning, not a refusal. The check asks `TransferRules::allows` and the `query_from` of the zone
for each target address, which is at most 200 zones times 16 targets. It leaves the zones below a
zone to the warning of `02-axfr.md` that already names them (ADR-303). A list names 8 targets at
most and counts the rest. The third case reads `node.toml`, which each node keeps for itself, so two
nodes can warn apart. An empty `outbound_addresses` gives no warning, because the system then picks
the source. It is a warning, not a refusal, because a node can gain the address later.

### Which zones send

A zone sends a NOTIFY where all of these hold:

1. It is an operator's primary zone. A stub zone holds no records of its own. A zone that this
   build serves itself, such as a private reverse zone, has no secondary. A secondary zone joins
   this list with `09-secondary-zone-types.md` ("Carried to later features").
2. It serves: it is turned on, and not stopped. A zone that the serial witness stops sends nothing,
   so no NOTIFY names a serial that the witness has not covered. A frozen zone serves, and it sends
   at a thaw that changes its records.
3. It holds no ANAME. A transfer of such a zone is refused (ADR-068), so its NOTIFY can only start
   a transfer that fails.
4. Its notify list holds at least one target.

### What starts a round

A round is the NOTIFY of one serial of one zone to one target, with its retries.

The trigger is a change of the SOA serial of a zone that sends (ADR-313). The task keeps, for each
zone id, apex and target, the last serial that a round ended with. After each publish of the zones,
it reads the live set. Where the serial of a zone that sends differs from that serial, it starts a
round. It reads the serial alone, never the records:

- A change of times alone, and a checkpoint that changes only marks, keep the serial, so they send
  nothing. ADR-156 point 17 asks for that.
- A sweep of aging that removes records moves the serial, so it sends.
- A `SerialMove` publishes N alone. Its middle serials never serve, so no round names one.
- Each serial that the live set holds was served, and its witness row and its source were synced
  before its publish (`01-serial-witness.md`). So a NOTIFY never names a change that a crash can
  take back: the rule of stable storage of RFC 1995 section 2 holds for NOTIFY too.
- The serial witness never lets a served serial go behind one that the apex served. So the task
  compares for a change, not for order, and needs no `is_ahead`.

A start knows no serial of any zone. So the first read of the live set starts a round for each
target of each zone that sends, as RFC 1996 section 4.1 suggests. Three more cases start the same
round: a target that a revision adds to a list, a zone that turns on, and a zone that serves again
after a stop. A secondary that already holds the serial answers the SOA query, and transfers
nothing.

**The signal.** `config::Live` gains `zones_changed() -> watch::Receiver<u64>`: a count that every
publish of the zones moves, `publish_after` and `publish_zones` both. `Live::changed` stays the
signal of a new revision alone. Its readers reload on it, and an update must not restart them
(review of `publish_zones`). A `watch` channel skips values. That is right here: a NOTIFY says
"the zone changed", and only the latest serial matters (RFC 1996 section 4.2). The task reads the
whole live set after each wake, so no change is lost between two wakes.

### The states of a round

The plan, `Rounds`, holds one entry for each zone id, apex and target. It is pure: each call takes
`now`, and it does no IO. The task does the IO.

| State      | Holds                                            | Next                                          |
| ---------- | ------------------------------------------------ | --------------------------------------------- |
| `Idle`     | The serial of the last round that ended, or that the plan dropped | `Waiting`, at a serial that differs |
| `Waiting`  | The serial, its kind, the time it started to wait, and its place in the queue | `Sending`, where pacing and the bound of rounds let it, up to REFRESH. `Idle` with `dropped`, at REFRESH where it cannot start |
| `Sending`  | The serial, the handle of the round in flight, and a newer serial that waits behind it, or none | At the end of the round, with its outcome: `Waiting` at the newer serial where one waits, else `Idle` |

A new entry knows no serial, so it goes straight to `Waiting` as a start round. `Idle` always holds
a serial.

The transitions:

- **A newer serial.** In `Idle`, the entry goes to `Waiting`. In `Waiting`, the serial is replaced,
  and the entry keeps its place and its time. In `Sending`, the round runs to its end. The new
  serial waits behind it, in the place of any serial that waited there before. When the round ends,
  the entry goes to `Waiting` at that serial, as a change round. Its next round has a new ID. Its
  wait counts from the moment the newer serial came, for the bound of REFRESH. A
  round is never cut for a newer serial. So each round to a secondary that is down comes to its end,
  also for a zone that changes often. The warning of a target that does not answer then still comes.
  The secondary that answers the older NOTIFY asks for the SOA, and gets the latest one (RFC 1996
  section 3.11). Only the latest serial waits, because only it matters to a secondary (section 4.2).
- **The kind.** A round is a `change` or a `start`. A start round comes from the first read, a new
  target, a zone turned on, or a zone that serves again. A start round that meets a newer serial
  becomes a change round.
- **The order.** The queue holds the change rounds first, then the start rounds, each in the order
  that they came. A change round goes before every start round of its target address and of its
  prefix. This is the reading of ADR-313 point 5, "rounds of a change go before rounds of a
  start", where a round waits for its address and its prefix alone. A round that cannot start
  keeps its address and its prefix for the rest of the pass, so no round behind it takes a place or
  a start of either before it. A start round of another prefix does not wait for it. A change
  round that is held back, by a secondary that is down or by a long transfer, would otherwise stop
  every start round of the server, also those of secondaries that have room (decision 86).
- **Pacing, best effort.** A secondary starts at most one transfer for each round. A transfer of
  this server has two limits for one client (`02-axfr.md`): 2 places at once, and 6 starts a minute
  for an address and 12 for its prefix. The prefix is the `/24` of IPv4 or the `/56` of IPv6. The
  pacing holds the rounds of each target address, and of its prefix, near those limits:
  - **Places.** A round starts only where the address and the prefix of its target each hold fewer
    than 2 places. A place is one of three things:
    - A round of that target address or prefix in `Sending`, until it ends.
    - A round of it that a reply ended in the last 30 seconds (`NOTIFY_CLAIM`). It holds a place
      for the transfer that the reply leads to, before that transfer arrives.
    - A transfer of that client in flight now, which `DnsService::transfer_places` gives.
    So at most 2 rounds of one address, and of one prefix, are in `Sending` at once, whether the
    secondary answers or not. The counts can name one transfer twice, which holds a round back for
    30 seconds at most.
  - **Starts.** A burst of 2 rounds, then one each 15 seconds for an address, and one each 6
    seconds for a prefix. In any minute an address gets at most 2 + 4 = 6 rounds, and a prefix at
    most 2 + 10 = 12.
  - **No promise of admission.** The pacing cannot see every limit of the transfer that a round
    leads to. The secondary can transfer from another address than the target. Its refresh timer
    spends starts of its own. The limit of 10 transfers on the server counts every client. So a
    round that a reply ended can still lead to a transfer that gets SERVFAIL. The recovery is the
    one of every refused transfer. The secondary asks again at the RETRY of the SOA of the zone, 900
    seconds by default. The next change of the zone notifies it again. The log of a transfer refused
    at a limit names the client and the limit (`02-axfr.md`).
  - The pacing changes no limit of a transfer. Another client of the same server keeps its 2 places
    and its starts.
- **The bound of REFRESH.** A round can wait as long as the REFRESH of the SOA of its zone, and
  never longer (RFC 1996 section 4.3 forbids only a longer wait). A round that waited longer is
  dropped, with the outcome `dropped`, before the pass. A round at its exact REFRESH starts where
  pacing lets it, and is dropped in the pass where pacing holds it back. A dropped round keeps
  nothing in the pass, so a round behind it in its prefix can start in the same pass. So no round
  starts past REFRESH, and a zone whose REFRESH is 0 notifies a free target at once (decision 90).
  By the time of a drop the secondary polls on its own. A newer serial behind a round in flight is
  judged when that round ends, from the moment it came. So the debug line of its drop can come up
  to the length of a round late, and no NOTIFY of it goes out past REFRESH.
- **The jitter.** A round waits a random time from 0 to 1 second before its first send, so that the
  rounds of several targets of one zone do not leave in the same moment (RFC 1996 section 4.3).
  Each start carries the deadline of its REFRESH. `Start::send_at` cuts the jitter to half the
  time left before it, so the first send never passes it. A round that starts at its deadline,
  such as one of a REFRESH of 0, sends at once. The task reads the clock again before the first
  send, because its sleep can wake late, and sends nothing past the deadline.
- **The bound of rounds.** At most 16 rounds are in flight on the server, each with one socket.
  The rest wait in `Waiting`.
- **The end of a round.** The entry goes to `Idle` with the serial of the round, whatever the
  outcome, or to `Waiting` where a newer serial waits behind it. A secondary that did not answer
  gets no more rounds of that serial. It polls at its refresh time, and the next change starts a
  round again.
- **A zone or a target that leaves.** A zone deleted, turned off, stopped, or at another apex, and
  a target that a revision takes out of a list, drop their entries. A round in flight is cancelled,
  with the outcome `cancelled`. This is the one case that cuts a round.
- **The process ends.** Nothing is durable. The next start sends a start round for each zone.

The task wakes at the earliest time of the plan: the next free room of a target, the end of a wait,
or the bound of REFRESH. It also wakes on `zones_changed`, and on the end of each round. A
transfer gives no signal at its end, so a round that waits for a place that a transfer holds reads
the places again after `NOTIFY_RECHECK`, one second.

### The round (`resolver::UpstreamClient::exchange_notify`)

```rust
impl UpstreamClient {
    /// One NOTIFY of the zone at `apex` to `target`, sent again after each of `waits` that
    /// passes with no reply.
    pub async fn exchange_notify(
        &self,
        apex: &Name<'_>,
        soa: Option<&Record<'_>>,
        target: SocketAddr,
        waits: &[Duration],
        sent: impl FnMut(),
    ) -> NotifyExchange;
}

pub struct NotifyExchange {
    pub outcome: NotifyOutcome,
    /// The datagrams that went out.
    pub sends: usize,
}

pub enum NotifyOutcome {
    /// A reply that matches, with its code.
    Replied(Rcode),
    /// No reply after the last wait.
    Unanswered,
    /// The system said that the target cannot be reached: a hard error of ICMP, such as port
    /// unreachable.
    Unreachable,
    /// No source address of the family, the socket could not be made, or a send failed.
    Failed(UpstreamError),
}
```

- The round makes one socket with `bind_exact`, on a port outside `exclude_ports`, by the source
  rule. Where `outbound_addresses` is empty, the system picks the source address, as for every query
  of this server. Where it names addresses, the source is the first of them in the family of the
  target. Where it names none of that family, the round fails, and no datagram goes out. Where that
  address cannot be bound, the round fails with no fall back, and no datagram goes out. A round that
  fails ends with `Failed` before any send. The socket is connected to the target. So it takes
  datagrams from the target address and port alone, which is the match of RFC 1996 section 3.6. On
  Linux, a hard error of ICMP then ends a read or a send, and the round ends as `Unreachable`. The
  errors are port unreachable (`ConnectionRefused`), host or network unreachable
  (`HostUnreachable`, `NetworkUnreachable`), and a filter that refused the datagram
  (`PermissionDenied`). Each says that the target cannot hear the NOTIFY, so more copies help
  nothing. Another system can report nothing, and the round then ends as `Unanswered`.
- The ID is random, from the source of `transaction_id`. Every send of one round carries the same
  ID and the same bytes, as the RFC asks of a retransmission.
- The round sends once for each wait, and waits after each send for a reply. The waits are 2, 4,
  8, 16, 32 and 60 seconds: one send and 5 retransmissions, as RFC 1996 section 3.6 suggests, with
  exponential backoff. The sixth send is the last one. Its wait of 60 seconds is the last wait for
  a reply, and no seventh send follows it. A round lasts at most 122 seconds. The waits are
  constants of `tadoru`, `NOTIFY_WAITS`, and the tests pass shorter ones.
- A reply that does not pass `Notify::check_reply` is dropped, and the round waits on. A reply that
  passes ends the round, whatever its code.
- At the end of the round, or at its drop, the socket closes. A late reply then meets a closed
  port.
- `sent` runs once after each datagram that goes out, at that moment. A round that the task
  cancels is dropped and gives no `NotifyExchange`, so the task counts `dns_notify_messages_total`
  through `sent`, and a cancel loses no datagram of the count.

### The messages (`dns_proto::notify`)

```rust
/// A NOTIFY request that this server sends.
pub struct Notify { /* the ID, the apex, and the wire bytes */ }

impl Notify {
    /// The NOTIFY of the zone at `apex`, with `soa` in the answer section where the whole message
    /// fits in 512 octets less `room`.
    pub fn new(id: u16, apex: &Name<'_>, soa: Option<&Record<'_>>, room: usize) -> Self;
    pub fn id(&self) -> u16;
    pub fn wire(&self) -> &[u8];
    /// The code of `reply`, where it is the reply to this request.
    pub fn check_reply(&self, reply: &[u8]) -> Result<Rcode, NotifyError>;
}

/// A NOTIFY request that this server got.
pub struct Received { /* the ID, the apex, the serial of the hint, the OPT record */ }

impl Received {
    pub fn read(message: &[u8]) -> Result<Self, NotifyError>;
    pub fn id(&self) -> u16;
    pub fn apex(&self) -> &Name<'static>;
    /// The serial of the SOA in the answer section, where it holds exactly one SOA of class IN
    /// at the apex.
    pub fn serial(&self) -> Option<u32>;
    pub fn edns(&self) -> Option<&Edns>;
    /// Whether the additional section holds a TSIG record, which `05-tsig.md` reads.
    pub fn signed(&self) -> bool;
}
```

The request (`Notify::new`):

- The header: QR 0, OPCODE 4, AA 1, and every other bit 0. RCODE 0. The flags word is `0x2400`.
- One question: the apex as the zone writes it, type SOA, class IN.
- The answer section holds the SOA record of the zone, where the whole message fits in 512 octets
  less `room`. Else the answer section is empty. The question and the SOA share one table of
  compression, so a normal SOA fits with room to spare.
- No OPT record, and nothing in the authority or additional sections (RFC 1996 section 3.9). 512
  octets is the size that every receiver takes without EDNS.
- `room` is the seam of TSIG: the octets that `05-tsig.md` keeps for the TSIG record. This feature
  passes 0.
- The caller passes `soa: None` for a target outside the `query_from` of the zone. The SOA is a
  record of the zone, and a client that `query_from` refuses never gets it in an answer. So a
  NOTIFY never hands it over either.

The reply check (`Notify::check_reply`), in this order. It holds the whole profile of the
response of RFC 1996 section 4.7:

1. The message reads, as a header and a question section at least. Else `Malformed`.
2. QR is 1, and OPCODE is 4. Else `NotAReply` or `Opcode`.
3. The ID is the ID of the request. Else `Id`.
4. The header bits TC, RD, RA and Z are 0, the reply holds no OPT record, and AA is 1 where RCODE
   is NOERROR. Else `Profile`. The request carries no OPT record, so its reply must carry none
   (RFC 6891 section 7), and RCODE is the four bits of the header. To find an OPT record, the
   check walks the records after the question, in any section, and reads only the owner, the fixed
   fields and the data length of each. The first record that does not read ends the walk, and the
   reply keeps the code of its header (decision 79). Section 4.7 gives a NOERROR
   response the flags QR and AA alone. An error response, such as the NOTIMP of section 3.12,
   comes from a server that does not serve the zone. So its AA is not checked. The bits AD and CD
   are ignored, the one reading of this check.
5. The question is the question of the request: one question, the apex in any case, type SOA,
   class IN. Every reply needs it, whatever its code. A reply with no question cannot show that it
   answers this request (RFC 1996 section 3.6). Else `Question`.
6. The answer, authority and additional sections are not read past that walk. A damaged record
   there does not fail a reply that matches, because RFC 1996 sections 3.3 and 3.9 give those
   sections no use (R-NT6-001).

The check gives the RCODE. A reply that fails a check is a `NotifyError` with the check that failed,
and the round drops it and waits on.

The reader of a request (`Received::read`), in this order. It holds the whole profile of the request
of RFC 1996 section 4.5:

1. The message reads. A message that does not is `Malformed`.
2. QR is 0. A response is `NotARequest`.
3. OPCODE is 4. Else `Opcode`.
4. AA is 1, the bits TC, RD, RA and Z are 0, and RCODE is NOERROR. A request outside this profile
   is `Profile`. RFC 1996 section 3.2 asks a reader to ignore such a message, and section 4.5 gives
   a request the flag AA and the code NOERROR. The bits AD and CD are read as 0, because they came
   after RFC 1996 ("RFC conformance"). That is the one reading of this check.
5. Exactly one question, of type SOA and class IN. Any other count, type or class is `Question`.
6. The answer section is the hint. Where it holds exactly one record, an SOA of class IN at the
   apex in any case, `serial` gives its serial. Any other answer section gives no hint, and the request still
   reads (RFC 1996 section 3.7).
7. The authority section is ignored (section 3.9). The additional section is ignored too, except
   for two records. One OPT record reads as in any query. A TSIG record sets `signed`, which
   `05-tsig.md` reads. The pipeline judges a signed request after the sender is known.

`Received` is the reader of the secondary side. It lands now for two reasons. Every test of the
sending side reads the request of its fake secondary through it. So the tests check the wire with
a reader, not with the writer. And the fuzz target of an untrusted reader runs from the
first commit, as `02-axfr.md` does for the reader of a transfer (ADR-192).

`NotifyError` is the error enum of the module: `Malformed(ProtoError)`, `NotARequest`,
`NotAReply`, `Opcode`, `Profile`, `Id` and `Question`.

### The receiving side (ADR-314, needs `09-secondary-zone-types.md`)

Where the binary set `DnsService::with_notifies`, `DnsService::answer` routes a message of opcode 4
to `pipeline::notify`. The route comes before the opcode check of `decide`, as the route of an
update does. That call hands the pipeline the slots of the secondary zones and the wake of their
refresh, as `with_updates` hands it the queue of updates. A service with no `with_notifies` never
takes the route, and every NOTIFY keeps NOTIMP from `decide` (RFC 1996 section 3.12).

Over UDP, only a sender that the zone allows gets an answer. A REFUSED to a forged source address is
a datagram that this server sends to a third party. It sends one for each datagram of the forger,
whatever its size. The pipeline already drops a query over UDP that a rate limit stops, for the same
reason. A stream transport has no forged source, so it answers with a code. The checks, in this
order:

1. **The profile.** A response (`NotARequest`) is dropped on every transport, as every response is.
   A request outside the profile of RFC 1996 section 4.5 is `Profile`. It is dropped on every
   transport, with no answer and no wake (section 3.2). A message whose header does not read never
   comes here, because the route reads its opcode from the header. It meets the answer of today.
2. **The transport.** DNS over TLS, DNS over HTTPS and DNS over QUIC answer REFUSED with Extended
   DNS Error 18. No standard sends NOTIFY over them.
3. **The body and the question.** Any other error of `Received::read`, `Malformed` or `Question`, is
   dropped over UDP, and gets FORMERR over plain TCP.
4. **The zone and the sender.** The zone is `Zones::at_apex(QNAME)`, and it must be a secondary zone
   of the operator that is turned on. The sender is `QueryContext::client_ip`, read canonical, as
   every check of a client. It is allowed where it is one of the addresses of the primaries of the
   zone, or inside its `notify_from`. A NOTIFY that is not allowed is dropped over UDP, and gets
   REFUSED with Extended DNS Error 18 over plain TCP.
5. **The signature.** A signed request from an allowed sender gets FORMERR until `05-tsig.md` reads
   the signature, as a transfer query does (`02-axfr.md`).
6. **The commit.** The pipeline merges the NOTIFY into the slot of the zone, and sends the wake of
   the refresh. The answer goes out only after both took. Where the wake cannot go, because the
   refresh has no receiver, the NOTIFY gets no answer. Any answer tells the primary to end its
   retries (RFC 1996 section 3.3). So a SERVFAIL ends them for a NOTIFY that nobody acts on. With no
   answer, the primary sends again.
7. **The answer.** NOERROR: the request with QR 1, AA 1 and the same ID, the question copied, no
   answer section, and an OPT record where the request carried one.

| Case                                                                               | UDP       | Plain TCP          | DoT, DoH, DoQ  |
| ---------------------------------------------------------------------------------- | --------- | ------------------ | -------------- |
| A service with no `with_notifies`                                                  | NOTIMP    | NOTIMP             | NOTIMP         |
| A response, or a request outside the profile                                       | No answer | No answer          | No answer      |
| A body that does not read, or a question that is not one SOA IN                    | No answer | FORMERR            | REFUSED, 18    |
| No zone at the apex, a zone turned off, a primary, a stub, a zone of this build    | No answer | REFUSED, 18        | REFUSED, 18    |
| A secondary zone, from a sender that is not a primary and not inside `notify_from` | No answer | REFUSED, 18        | REFUSED, 18    |
| An allowed sender, a signed request until `05-tsig.md`                             | FORMERR   | FORMERR            | REFUSED, 18    |
| An allowed sender, the refresh with no receiver                                    | No answer | No answer          | REFUSED, 18    |
| An allowed sender, the zone stopped or expired included                            | NOERROR   | NOERROR            | REFUSED, 18    |

One code for a stranger on each transport: no answer over UDP, and REFUSED over a stream, whether a
zone is there or not. So a NOTIFY tells a stranger nothing about which zones exist. Over UDP this is
RFC 1996 section 3.10 as written: the request is ignored. Over TCP, a primary that sends from the
wrong address hears so at once. Each refusal is a debug line and a count.

**What is left of reflection.** A forged source address can lie inside the primaries of a zone, or
inside its `notify_from`. It then gets one NOERROR for each datagram of the forger, no larger than
the request. That is a reflection of one datagram for one, toward those addresses alone. An address
proves no sender, so no check of an address can close it. The proof is a signature. With TSIG
(`05-tsig.md`), a zone that names a key can answer only a signed NOTIFY, which closes it. Until
then, the reach of the reflection is the reach of `notify_from`, so the check of a revision warns
where it is broad.

**`notify_from`.** The networks whose hosts can notify a zone, beside its primaries. It takes the
forms of `query_from`, with 64 entries at most. It stands in `zone.toml` of a secondary, and in
`[zones]` as a default for each secondary that names none, which it replaces whole. The primaries
can always notify their zone, so no setting can lock them out (RFC 1996 section 3.10). An address
only proves a network, not a sender, as for the rules of a transfer. The check of a revision warns,
and refuses nothing, for a wide entry. A wide entry is a network of IPv4 shorter than `/16`, or of
IPv6 shorter than `/48`. The warning reads: "zone `<id>` takes NOTIFY from `<range>`, and every
address there can make this server answer a forged NOTIFY". A `notify_from` names the few hosts that
notify, so a range that wide is a reflection that the operator did not mean. The bound is tighter
than the warning of a transfer rule (`02-axfr.md`). A transfer answers a TCP connection, and a
NOTIFY answers a datagram.

**The slot of a zone.** The slot holds what the next check of the zone needs. It merges in one
direction only, so a later NOTIFY never takes back what an earlier one asked for:

- `check`: whether the zone needs a check. The pipeline sets it where the NOTIFY has no hint, or a
  hint that differs from the serial that the zone holds at that moment. A later NOTIFY can set it,
  and never clears it. So an equal hint after a hint that differs still leads to a check.
- `sender`: the first primary of the zone that sent a NOTIFY that set `check`. A later NOTIFY
  never replaces it.
- The refresh takes the slot whole and leaves it empty, under one lock, so a NOTIFY that arrives
  during a check fills a new slot, which leads to one more check after it.

**The wake.** The wake is a `tokio::sync::watch` value, a count that each commit moves. A watch
holds one value and no queue, so 1,000 NOTIFY while the refresh is busy leave one pending wake,
whatever their number. The refresh reads every slot at each wake, so no slot waits for a wake of
its own. `watch::Sender::send` fails where no receiver is left, which is how step 6 knows that the
wake cannot go. The work that a flood queues is one slot for each zone and one wake (RFC 1996
section 4.4).

**The contract for the refresh** (`09-secondary-zone-types.md` builds it):

- One check of a zone runs at a time. A slot filled during a check leads to one more check after it,
  so a change during the check is not lost.
- A slot whose `check` is not set leads to no check (section 3.7). The hint never starts a
  transfer and never changes a timer (section 3.8). A forged hint can only skip a check where every
  NOTIFY of the slot named the serial that the zone holds.
- The check asks the `sender` first, where the slot holds one, and the other primaries in turn
  after it (section 3.11, note). A slot set by a sender inside `notify_from` alone leads to the
  primaries in their order.
- The checks that NOTIFY starts leave at most 20 a second over the server, which bounds the SOA
  queries that forged NOTIFY can cause (RFC 1996 section 5).

### Limits and timeouts (ADR-313)

| Constant             | Value                                   | Crate       | Why                                                   |
| -------------------- | --------------------------------------- | ----------- | ----------------------------------------------------- |
| `MAX_TARGETS`        | 16 targets in a list                    | `zone`      | More than any homelab has secondaries. 200 zones make 3,200 at most |
| `NOTIFY_LIMIT`       | 512 octets for the request              | `dns-proto` | Every receiver takes it without EDNS                  |
| `NOTIFY_WAITS`       | 2, 4, 8, 16, 32 and 60 seconds, one after each of 6 sends | `tadoru` | One send and 5 retransmissions, with backoff (RFC 1996 section 3.6). No send after the last wait |
| `NOTIFY_PLACES`      | 2 places for an address, and 2 for its prefix | `tadoru` | The 2 places at once that a transfer gives one client (`02-axfr.md`) |
| `NOTIFY_CLAIM`       | 30 seconds that an ended round claims a place | `tadoru` | The time a secondary takes from a reply to its transfer |
| `NOTIFY_BURST`       | 2 rounds of one address, and 2 of its prefix, at once | `tadoru` | No more rounds at once than places |
| `NOTIFY_SPACING`     | 15 seconds a round for an address, 6 for its prefix | `tadoru` | At most 6 starts a minute for an address and 12 for a prefix (`02-axfr.md`) |
| `NOTIFY_JITTER`      | 0 to 1 second before the first send     | `tadoru`    | Several targets of one zone do not get it in the same moment (RFC 1996 section 4.3) |
| `NOTIFY_AT_ONCE`     | 16 rounds in flight                     | `tadoru`    | One socket each                                       |
| `NOTIFY_RECHECK`     | 1 second                                | `tadoru`    | A round that waits for a place of a transfer reads the places again. A transfer gives no signal at its end |
| `NOTIFY_CHECKS`      | 20 checks a second that NOTIFY starts   | `tadoru`    | The receiving side, `09-secondary-zone-types.md`      |

The limits are constants, as those of a transfer are. RFC 1996 section 3.6 asks for the waits as
settings. Feature 06 of phase 11 makes the timeouts of TCP keys of a file, and these can join them
then.

### Failure and crash points

Nothing of a round is durable, so no crash leaves a wrong state. A crash can lose a NOTIFY, and the
next start sends one for each zone.

| Point                                                         | What happens                                                    |
| ------------------------------------------------------------- | --------------------------------------------------------------- |
| A crash after a publish, before its NOTIFY goes out           | The next start sends a start round for each zone that sends     |
| A crash during a round                                        | The same                                                        |
| The socket cannot be made                                     | `Failed`, a warning for the target. The next change tries again. The secondary polls at its refresh |
| The source address of `outbound_addresses` went away, or a list with addresses names none of the family | `Failed` before any send, so no datagram leaves from an address that the secondary does not know |
| A reply with no question, or another question                 | Dropped. The round waits on                                     |
| The target holds 2 places, rounds in `Sending` included       | Its rounds wait until a place frees, within the bound of REFRESH |
| A round leads to a transfer that a limit refuses              | The secondary asks again at the RETRY of the SOA, and the next change notifies it again. The pacing is best effort |
| No reply after the last wait                                  | `Unanswered`, a warning for the target                         |
| ICMP port unreachable, or another hard error of ICMP          | `Unreachable`, a warning for the target, and the round ends (RFC 1996 section 3.6) |
| A reply of NOTIMP                                             | The round ends, with an info line once for the target (RFC 1996 section 3.12) |
| A reply of REFUSED or another code                            | The round ends, with a warning for the target. A BIND secondary refuses a NOTIFY from an address that is not its primary |
| A forged reply that passes the check                          | The round ends early. The secondary polls at its refresh. A forger needs the random ID and port, off the path |
| The zone changes during a round                               | The round runs to its end. A round of the new serial follows it |
| A revision takes the target out of the list                   | The round is cancelled                                          |
| The witness stops the zone                                    | Its entries go. When the zone serves again, a start round goes  |
| A start with 200 zones and one target                         | The change rounds go first, then the start rounds. After a burst of 2, one round goes each 15 seconds, and only while the target has a free place. A start round that waits past the REFRESH of its zone is dropped |

### What an operator sees

**Settings.** `notify` in `[zones]` of `server.toml`, and `notify` in `zone.toml` of a primary.
There is no list by default. Every node of a cluster shares both files. The source of a NOTIFY
follows the source rule. Where `outbound_addresses` is empty, the system picks the source address,
as for every query of this server. Where it names addresses, the source is the first of them in the
family of the target. Where it names none of that family, the round fails, and no datagram goes out.
Where that address cannot be bound, the round fails with no fall back, and no datagram goes out. A
secondary checks the source address of a NOTIFY against its primaries. So on a machine with several
addresses, `outbound_addresses` names the address that each secondary knows. A warning of the
revision names a family that such a list does not name. `notify_from` comes with the receiving side.

**Log lines.** The state of each target address decides the level. So a secondary that is down
for a day writes one warning, not one for each change.

| Level | Message                                   | Fields                                         |
| ----- | ----------------------------------------- | ---------------------------------------------- |
| info  | `notified a secondary`                    | zone, apex, serial, target, sends. The first answer of a target after a start or after a failure. Later answers are debug |
| warn  | `a secondary did not answer a NOTIFY`     | zone, apex, serial, target, sends, outcome, and the error of a round that failed. The first failure of a target in a row. Later failures are debug |
| warn  | `a secondary refused a NOTIFY`            | zone, apex, serial, target, rcode. The first refusal of a target in a row |
| info  | `a secondary does not take NOTIFY`        | zone, target. A reply of NOTIMP, once for the target |
| debug | `dropped a NOTIFY past the refresh time`  | zone, serial, target                           |
| debug | `cancelled a NOTIFY`                      | zone, serial, target, reason                   |

The receiving side adds a debug line `refused a NOTIFY`, with the name, the sender and the reason,
and an info line `a primary notified a zone`. A refusal is a debug line, because a stranger can send
one per packet, as for a transfer. Its counter carries the volume.

**Metrics.** `manual/observability.md` lists them.

| Metric                        | Type    | Labels    | Counts                                                   |
| ----------------------------- | ------- | --------- | -------------------------------------------------------- |
| `dns_notify_rounds_total`     | counter | `outcome` | Each round that ended: `answered`, `notimp`, `refused`, `unanswered`, `unreachable`, `failed`, `dropped`, or `cancelled` where its zone or its target left |
| `dns_notify_messages_total`   | counter | none      | Each datagram of NOTIFY that went out, the retransmissions included |
| `dns_notify_waiting`          | gauge   | none      | The rounds that wait or run now                          |
| `dns_notify_received_total`   | counter | `result`  | The receiving side: each NOTIFY read, as `accepted`, `refused` or `malformed` |
| `dns_refused_total`           | counter | `reason`  | Gains the reason `notify`, with the receiving side       |

**Query log.** The sending side writes no row, because a row is for a query that this server
answers. The receiving side writes one row for each NOTIFY, as for an update: the name of the zone,
`qtype` 6 and the code. `manual/query-log.md` says so.

**API.** `GET /api/server` answers `zones.notify`, and the schema of the read holds it from the
types of `config::raw`. `PATCH /api/server` takes `zones.notify` and `PATCH /api/zones/{id}` takes
`notify`, as they take `query_from`. `manual/api.md` is generated again. `GET /api/zones/{id}`
answers the notify list of a primary zone in `replication.notify`, beside the rules of a transfer
of `02-axfr.md`, so the API part of the exit criterion holds for NOTIFY. A list holds the targets
of `zone.toml` in its order, each an address with its port, as `GET /api/server` writes them.
`null` means that the file names no `notify`, so the zone takes the list of `[zones]`. An empty
list means `notify = []`, so the zone notifies nobody. The field is required and nullable in the
schema. The read answers the value of `zone.toml` alone, never the list that the zone takes from
`[zones]`, and the list sent back as a `PATCH` changes nothing.

**Manual pages.**

| Page                        | Gains                                                                  |
| --------------------------- | ---------------------------------------------------------------------- |
| `manual/configuration.md`   | `notify` in `[zones]` and in `zone.toml`: the forms, the replace rule, `[]`, the bound, the refusals, the warnings. With the key, in the same commit, because a test holds the page to `config::raw` |
| `manual/zones.md`           | In "Zone transfers", a part "NOTIFY": what goes out and when, the retries, the source address and `outbound_addresses`, what a BIND secondary needs (this server among its primaries) |
| `manual/troubleshooting.md` | "A secondary does not hear of a change": each warning, what it means, and what to check. Each refusal of a list |
| `manual/observability.md`   | The three metrics of the sending side, and later the two of the receiving side |
| `manual/query-log.md`       | The row of a NOTIFY, with the receiving side                           |
| `manual/rfcs.md`            | RFC 1996 as Partial                                                    |
| `manual/api.md`             | Generated again                                                        |

### Security

A NOTIFY is new outbound traffic, so it goes only where an operator wrote an address.

- **No new listener and no new port.** The sending side opens one outbound socket for each round.
  The receiving side answers on the listeners of `listen`.
- **The operator names every target.** A list holds addresses, never names that a record gives.
  An update that adds an NS record, or a zone file with a hostile NS set, cannot point this server
  at an address. The RFC default of the NS set is left out for that reason (ADR-313).
- **Bounded traffic.** A round sends at most 6 datagrams of at most 512 octets. One target gets at
  most 2 rounds at once and one each 15 seconds after. A client that an update policy allows can
  move the serial often, and still causes no more than that.
- **The source address follows the source rule.** Where `outbound_addresses` is empty, the system
  picks the source address, as for every query of this server. Where it names addresses, the source
  is the first of them in the family of the target. Where it names none of that family, the round
  fails, and no datagram goes out. Where that address cannot be bound, the round fails with no fall
  back, and no datagram goes out. So a NOTIFY never leaves from another address than one that the
  operator named, where the operator named any.
- **The SOA follows `query_from`.** A target outside the `query_from` of the zone gets a NOTIFY
  with no answer section, and a warning names it.
- **A forged reply.** The socket is connected, its port and the ID are random, and the reply must
  carry the question. A forged reply that passes ends a round early. The cost is a secondary that
  waits for its refresh.
- **The receiving side answers no stranger over UDP.** A forged source address outside the
  primaries of the zone and its `notify_from` gets no datagram from this server. Over a stream a
  stranger gets REFUSED with code 18. On both, it learns nothing about which zones exist.
- **One reflection is left.** A forged source address inside the primaries or `notify_from` gets
  one NOERROR for each datagram, no larger than the request ("What is left of reflection"). A
  warning names a `notify_from` wider than a `/16` of IPv4 or a `/48` of IPv6. TSIG
  (`05-tsig.md`) is the fix, because only a signature proves a sender.
- **Bounded work.** A forged NOTIFY from an allowed address costs one check of the zone. Copies of
  it cost one slot and one pending wake. All checks together stay at 20 a second (RFC 1996
  section 5).
- **No answer without the work.** NOERROR goes out only after the slot and the wake took, so a
  primary never ends its retries for a NOTIFY that nobody acts on.
- **Check the denial first.** The first tests of the receiving side are a stranger, a primary zone,
  and a sender outside `notify_from`, over UDP and over TCP. Over UDP each gets no answer, over TCP
  REFUSED, and none wakes the refresh. Beside them stands the control, the allowed sender, which
  gets NOERROR on both and wakes the refresh once.

### What later features add

- **TSIG (`05-tsig.md`).** A zone names the key that signs its NOTIFY, `notify_key`. The seams:
  `Notify::new` keeps `room` octets for the TSIG record. `exchange_notify` gains the key. It signs
  the bytes before the first send. It checks the signature of a reply after `check_reply`, before
  the reply ends the round. A reply that fails the signature is dropped, and the round waits on.
  `Received::read` reads the TSIG record that `signed` marks now. The receiving side checks it after
  the sender, in the place of the FORMERR of step 5. `05-tsig.md` decides whether a key proves a
  sender where its address alone does not.
- **Secondary zone kinds (`09-secondary-zone-types.md`).** The secondary kind, its primaries, the
  refresh that a NOTIFY starts under the contract above, and the start of the receiving side. It
  also sends NOTIFY downstream, which "Carried to later features" requires.
- **XoT (`06-xfr-over-tls-quic.md`).** It carries transfers over TLS and QUIC. This file keeps
  NOTIFY on UDP.
- **Catalog zones (`07-catalog-zones.md`).** It decides the notify list of a member zone that a
  catalog makes.
- **Clustering (phase 14), an open question.** Which node of a cluster notifies is not decided.
  Every node that sends multiplies the traffic, and each node address must then be a primary that
  the secondary knows. Phase 14 decides it. Until then, each node notifies the lists of its own
  revision. ADR-007 says that NOTIFY serves secondaries outside the cluster alone.
  `14-clustering/00-phase.md` carries the decision.

### Carried to later features

Each line is a requirement. The named file takes it as it is written. The status of
RFC 1996 waits for the first two.

- **`09-secondary-zone-types.md`: NOTIFY downstream** (RFC 1996 sections 4.2 and 4.6). A secondary
  zone takes `notify`, and its list. After each transfer that moves the serial that it serves, it
  sends a NOTIFY round to each target. It uses the trigger of this file, and never sends before the
  transfer is whole and loaded. Test: BIND as the primary, this server as its secondary, and a
  downstream secondary with a refresh of one day. A change on BIND reaches the downstream secondary
  within 10 seconds. Control: the same chain with no list on this server, where the downstream
  secondary keeps its old serial.
- **`09-secondary-zone-types.md`: the refresh of the contract** in "The receiving side": one check
  of a zone at a time, the slot, the wake, the sender first, and 20 checks a second.
- **`05-tsig.md`: a signed NOTIFY**, in both directions, at the seams of "What later features add".
- **`14-clustering/00-phase.md`: which node notifies**, an open question until that phase.

## RFC conformance and deviations

RFC 1996 becomes `partial` in the task that opens NOTIFY in the binary, with this file as its owner:
the sending side of a primary is whole. It stays `partial` after the receiving side. It becomes
`done` only where `09-secondary-zone-types.md` also sends NOTIFY downstream from a secondary
(sections 4.2 and 4.6), the first line of "Carried to later features".

1. **A choice: the notify set is the list that an operator writes** (section 2.1). The RFC default
   is the NS set less the MNAME, and the RFC lets an implementation replace it. This server
   notifies only the addresses of the list, and nobody by default. A record never chooses a
   target, and no name needs a lookup.
2. **Deviation from section 3.6, note: the waits are constants.** The RFC suggests them as settings.
   Here they are 2 to 60 seconds with 5 retransmissions, as the limits of a transfer are constants.
3. **Deviation from section 4.3, note: the delay is no setting.** Pacing for each target and a
   jitter of up to 1 second take its place. The rule of the section, no wait past REFRESH, holds.
   The pacing is best effort: it promises no admission of the transfer that a round leads to.
4. **Not a deviation: UDP alone** (section 3.4). TCP is for a primary with a reason for it. A
   firewall that lets only TCP through is the one case left out.
5. **Not a deviation: the match of a reply** (section 3.6): the ID, the question, the source
   address and the port. Every reply needs the question, an error reply included. A reply of
   NOERROR needs the profile of section 4.7, AA included. **A reading:** an error reply needs no
   AA, and AD and CD are ignored.
6. **Not a deviation: NOTIMP ends the round** (section 3.12).
7. **Not a deviation: a NOTIFY at the start** (section 4.1), for each zone that sends.
8. **Sections 3.2 and 4.5, for the receiving side.** A request outside the profile of section 4.5
   (AA clear, a code other than NOERROR, or TC, RD, RA or Z set) is ignored, with no answer, as
   section 3.2 asks. **A reading:** the bits AD and CD are read as 0. They came after RFC 1996, so
   the section cannot have meant them, and a sender that sets one still means a NOTIFY.
9. **Section 3.10, for the receiving side.** Over UDP, a NOTIFY from a host that is not a known
   primary, or inside `notify_from`, is ignored, with no answer, as the section asks. **A reading:**
   over a stream it gets REFUSED with code 18. A stream has no forged source, and the primary learns
   its fault at once. On both, the log line is at debug level with a counter, in place of an error
   line. A stranger can send one per packet, and an error line for each is a flood of the log.
10. **Not a deviation: the hint** (sections 3.7 and 3.8). It only skips a check where every NOTIFY
    of the slot named the serial held.
11. **Not a deviation: the response** (section 3.3). NOERROR goes out only where the refresh took
    the NOTIFY, so a response always means that the secondary acts on it.
12. **Not a deviation: the sender first** (section 3.11, note), and **one check at a time** (section
    4.4), in `09-secondary-zone-types.md`.
13. **Not yet: NOTIFY downstream from a secondary** (sections 4.2 and 4.6). The RFC asks a
    secondary that is also a primary to notify its own secondaries after its transfer. This file
    sends from a primary alone, and `09-secondary-zone-types.md` carries the rest.

The status column of `docs/00-project/03-rfc-index.md` changes in the task that opens NOTIFY in the
binary, not before.

## Decisions

ADR-313 holds the sending side, and ADR-314 the receiving side. On 2026-11-01 Zeus took the
recommended option of each question, under the instruction of the maintainer of 2026-10-30. The
answers fold in the seven findings of the plan pass of Codex (NT1P-001 to NT1P-007). They also fold
in the findings of the review of the documents (A-001 to A-005, R-NT-001 to R-NT-003, C-002, C-003,
C-005 and C-006). The design above follows these answers:

- **The notify set.** The list of an operator, no NS set, nobody by default.
- **The shape of the setting.** `notify`, a list of addresses, in `zone.toml` and in `[zones]`. The
  list of a zone replaces that of `[zones]` whole, and `[]` names nobody.
- **The trigger.** A change of the serial of a zone that serves, read from the live set after each
  publish of the zones.
- **A start.** One round for each zone that sends and each target, after the rounds of changes.
- **The source address.** The source rule (NT1P-002, R-NT-003). Where
  `outbound_addresses` is empty, the system picks the source address, as for every query of this
  server. Where it names addresses, the source is the first of them in the family of the target.
  Where it names none of that family, the round fails, and no datagram goes out. Where that address
  cannot be bound, the round fails with no fall back, and no datagram goes out.
- **Pacing and retries.** Constants: 6 sends with waits from 2 to 60 seconds and no send after the
  last wait. For each target address and prefix: 2 places, with a round in `Sending` as one. A burst
  of 2, then one round each 15 seconds for an address and each 6 seconds for a prefix. No wait past
  REFRESH. The pacing is best effort, with the RETRY of the secondary and the next change as the
  recovery (NT1P-004, A-001, A-003, R-NT-001).
- **A newer serial.** It waits behind the round in flight, which runs to its end (A-002).
- **The reply and the request.** Every reply needs the question of the request (NT1P-003). Both
  readers check the whole profile of the RFC, with AD and CD as the one reading (C-002).
- **The SOA in the request.** Where it fits in 512 octets and the target is inside `query_from`.
- **The transport.** UDP alone.
- **The gate.** The task starts in the binary only after the task of `02-axfr.md` that opens zone
  transfers.
- **The receiving side.** Over UDP, no answer to a NOTIFY that is not allowed (NT1P-001). Over a
  stream, REFUSED with code 18. RD, TC, RA or Z set: no answer on every transport (NT1P-007). The
  slot merges in one direction (NT1P-005), and NOERROR goes out only after the slot and the wake
  took (NT1P-006). The wake is one watch, which coalesces (C-006). The primaries of a zone always,
  and `notify_from` beside them, with a warning where it is wide (R-NT-002, A-004). A service with
  no `with_notifies` keeps NOTIMP (A-005).
- **RFC 1996 `done`.** Only with the NOTIFY downstream of `09-secondary-zone-types.md` (C-003).
- **A cluster.** Not decided. It is an open question for phase 14, which carries it (C-005).
  Until then, each node notifies the lists of its own revision.

## Tasks

Each task is one commit of about 400 changed lines, tests included, in this order. The tasks up to
"open NOTIFY in the binary" ran in tests alone. No answer, no log line and no datagram of the
binary changed. That task opened the gate, and the binary now sends NOTIFY.

- [x] Documents: ADR-313 and ADR-314 in the log. This file. `00-phase.md` names the gate and the
      receiving side. `docs/README.md` notes the docs of feature 04. The RFC index keeps RFC 1996
      at `planned` until code lands. `docs/99-reference/glossary.md` gains "Notify list" and
      "NOTIFY round". `14-clustering/00-phase.md` carries the question of which node notifies.
- [x] `dns-proto`: `notify::Notify`, its writer and `check_reply`, and `NotifyError`.
      - Tests on hand-written octets: the flags word `0x2400`, the question, the SOA in the answer
        section. Control: the same zone with an SOA whose names make the message 513 octets has an
        empty answer section, and one at 512 keeps it. `room` of 1 moves that edge by one. Break:
        set RD in the writer, and the octet test fails.
      - Each check of the reply in its order, each altered field beside a conforming reply as its
        control (C-002): QR 0, another opcode, another ID, and TC, RD, RA and Z each set alone. A
        NOERROR with AA clear is dropped, and a REFUSED with AA clear passes. Another name, type or
        class fails. A REFUSED with no question is dropped, and a REFUSED with the question gives
        REFUSED (NT1P-003). Breaks: skip the check of AA, and the test of NOERROR with AA clear
        fails. Let an error code pass with no question, and that test fails.
      - What it built. `dns_proto::notify` (`src/notify.rs`) holds `Notify`, `NotifyError` and
        `NOTIFY_LIMIT`. Two points go past the line. `Notify::new` puts `soa` in the answer section
        only where it is an SOA of class IN at the apex, in any case, so the writer never sends a
        hint that `Received::read` would not take. `check_reply` reads the header and the question,
        and then walks the records after the question only to find an OPT record. A reply with one
        is `Profile`, since the request carries none (RFC 6891 section 7, review R-NT5-002), so the
        code is the four bits of the header. The first record that does not read ends the walk, and
        a reply that matches keeps its code (R-NT6-001, decision 79). Steps 1, 4 and 6 above say
        so. `Flags` clears Z,
        so both readers take it from the octets, through `Flags::reserved_on_wire`. Variants carry
        their context: `Opcode(Opcode)` and `Id { expected, got }`.
- [x] `dns-proto`: `notify::Received`, the reader of a request.
      - Each check of its order, each altered field beside the conforming request as its control
        (C-002, NT1P-007): AA clear, an RCODE of 1, 2 and 15, and TC, RD, RA and Z each set alone
        give `Profile`. AD and CD set still read. Breaks: leave Z out of the check, and its test
        fails. Leave out the check of AA, and the test of AA clear fails.
      - The hint: one SOA at the apex in another case gives its serial. Two SOA records, an A
        record, and an SOA at another name each give no hint, and the request reads. Authority
        records are ignored. An OPT record reads, and a TSIG record sets `signed`. Break: read the
        hint from the first record of any type, and the test of the A record fails.
      - A round trip: `Notify::new` read back by `Received::read` gives the apex and the serial.
      - What it built. `Received` is in `src/notify/received.rs`. The code of step 4 is the whole
        code, so an OPT record that carries the upper bits of an extended code puts a request
        outside the profile, beside its control with no upper bits. The hint is an SOA of class IN
        alone (review R-NT5-001): an SOA of class CH at the apex gives no hint, and step 6 above
        says so. `apex` keeps the case of the request. Only `RData::Soa` holds a serial, so
        no reader takes one from an A record alone. The break of the hint is therefore a reader
        that takes any SOA of the apex in the answer section, and the test of an A record beside
        an SOA fails under it.
- [x] `dns-proto`: the fuzz target `notify_read`, and a property test.
      - The target reads each input as a request and as a reply to a fixed `Notify`, and never
        panics. Where a request reads, its question is SOA IN, AA is 1, and its code is NOERROR. Its
        bits TC, RD, RA and Z are 0. Its hint is the serial of an SOA at the apex. Where a reply
        passes, it holds the question, its bits TC, RD, RA and Z are 0, and a NOERROR has AA. Seeds
        from `cargo test -p dns-proto seeds`. A 60-second smoke run. Zeus adds the target to the
        list in `AGENTS.md`.
      - The property test, with a seeded generator: random apexes and SOA records through
        `Notify::new` and `Received::read`. Control: a writer that drops the answer section fails
        the property on the hint.
      - What it built. The checks are in `src/notify/fuzzing.rs`, as for the targets of a
        transfer, so `cargo test` runs the seeds and the regressions through them, every cut of
        each seed, and every flags word on a request and on a reply. The target also writes each
        request that reads again through `Notify::new`, with its hint, and reads it back. Its
        seeds include an SOA of class CH as the hint, a reply with an OPT record of BADVERS, and a
        reply with a damaged additional record that gives NOERROR (R-NT5-001, R-NT5-002,
        R-NT6-001). The property test is `tests/notify.rs`: 3,000 cases, about one in
        six past 512 octets.
- [x] `zone` and `config`: `NotifyTargets`, `Overrides::with_notify` and `notify`, and `notify` in
      `[zones]` of `server.toml`, read and checked.
      - Each refusal of an entry, with its own message and its place: the unspecified address, a
        multicast address, `255.255.255.255`, port zero, a scheme, an entry twice, and 17 entries.
        The words name a secondary, not a resolver. Controls: a loopback address, an IPv6 address
        with a port, and 16 entries pass. An IPv4 address in its IPv6 form reads as IPv4. Break:
        drop the check of a duplicate, and its test fails.
      - The words "sends no NOTIFY yet" in `raw.rs`, the default `server.toml` and
        `manual/configuration.md`. `GET /api/server` answers it, and `manual/api.md` is generated
        again.
      - What it built. `zone::NotifyTargets` is in `src/notify.rs` of `zone`, and
        `NotifyTargets::new` makes each address canonical before it looks for one twice, so
        `192.0.2.53` and `[::ffff:192.0.2.53]:53` are one target. The one reader of a list is
        `config::notify::list_of`, which the reader of `zone.toml` takes next. It also refuses a
        name, with words that say why: no record chooses where a NOTIFY goes. `GET /api/server`
        answers `zones.notify` as `[]` where no target is written, and each entry with its port,
        such as `192.0.2.53:53`. The default `server.toml` writes `# notify = []`. A test holds the
        words of the three files. `manual/troubleshooting.md` gains "A notify list the server will
        not take".
      - After review R-NT8 (decision 81). The old compatible form, `::192.0.2.53`, is judged as
        its IPv4 address and then refused with that address to write. `::` and `::1` mean
        themselves. `NotifyTargets::canonical` keeps the scope of a unicast link-local address
        and drops every other, so two targets are one on the same address, port and scope, as
        `cross_file::endpoint` compares them. A link-local entry with no scope is refused, and
        `fe80::53%2` with no port takes 53. A `Set` of `zones.notify` that checks to the list of
        the file keeps the text (`notify::kept`, called from `edit_text`), so a `GET` sent back
        as a `PATCH` changes nothing.
- [x] `config`: `notify` in `zone.toml`, which replaces the list of `[zones]` whole.
      - `config::notify::targets_of`. Tests: with `[zones]` naming A, a zone with no key notifies
        A, a zone that names B notifies B alone, and a zone with `notify = []` notifies nobody. A
        stub with `notify` is refused with the message of a key of a primary.
      - `PATCH /api/server` with `zones.notify` and `PATCH /api/zones/{id}` with `notify`: a list,
        `[]` and `null`, each read back. A list equal to the one in the file spends no revision.
      - What it built. `zones::overrides_of` reads the key with `notify::list_of`, so a refusal
        names `notify[1]` with the words of `[zones]`, and a stub refuses the key, `[]` included.
        `GET /api/zones/{id}` answers no key of `zone.toml` yet, so the test of a zone reads each
        write back from `zone.toml` and from the revision that runs, through `targets_of`. The
        test of the server reads it from `GET /api/server` and from the revision. The manual gains
        "NOTIFY: `notify`" under `zone.toml`.
      - After review R-NT8. `notify::kept` compares the lists of `zone.toml` too, so a `PATCH` of
        `["198.51.100.53:53"]` to a file that writes `["198.51.100.53"]` changes nothing. Each
        route has a test of a read sent back, with the file and the revision unchanged. The reader
        of `zone.toml` keeps the scope of a link-local target, and refuses one with no scope.
- [x] `config`: the three warnings of a revision, logged with the warnings of the transfer rules
      under one bound of 64 lines.
      - Tests: a target that no rule allows warns, and its control, a target that a rule allows,
        does not. A target outside `query_from` warns. A zone with an ANAME and a list warns, and
        the same zone with no list does not. A list of 10 such targets names 8 and counts 2.
      - Test of the source (R-NT-003): an IPv4 target with `outbound_addresses` that names IPv6
        alone warns. Controls: the same target with an IPv4 entry, and with an empty list, each
        warn nothing. Breaks: warn on an empty list, and the test of the empty list fails. Read the
        family of the first entry alone, and the test of a list of IPv6 then IPv4 warns where it
        must not.
      - What it built. `config::notify::warnings` gives `NotifyWarning::Refused`, `Aname` and
        `NoSource`, and `transfer::log_warnings` logs them after the warnings of transfers, under
        one bound of 64 lines. Its line for the rest now names "zone transfers and NOTIFY". A zone
        with an ANAME gets that warning alone, because it sends nothing. The first warning names
        the file of the list, the second `records.zone`, and the third `node.toml`. A warning
        names each target with its port, such as `192.0.2.53:53`.
- [x] `config`: `Live::zones_changed`, moved by `publish_after` and by `publish_zones`.
      - Tests: `publish_zones` moves `zones_changed` and leaves `changed` as it was. `publish_after`
        moves both. Break: leave out the send in `publish_zones`, and its test fails.
      - What it built. The count moves with `send_modify`, after the store and outside the
        publishing lock, so it moves with no receiver too, and a reader that subscribes later
        starts from the count of now. A test holds that. A publish of the same revision again
        moves the count, because it publishes the zones.
- [x] `resolver`: `bind_exact` and `UpstreamClient::exchange_notify`, one round to one target.
      - The socket from `bind_exact`, connected, under the socket budget, by the source rule, with
        no fall back from an address that the operator named (NT1P-002, R-NT-003). The same bytes
        and ID on each send. One send for each wait, and no send after the last one. The waits as an
        argument.
      - Tests with a fake secondary on `127.0.0.1`, which reads each request through
        `Received::read`: a reply to the second send ends the round with 2 sends. No reply gives
        `Unanswered` after 6 sends, and never a seventh. A reply with another ID is dropped and the
        round goes on, beside its control with the right ID. A REFUSED with no question is dropped,
        and the matching reply after it ends the round. NOTIMP ends the round. A closed port gives
        `Unreachable`, on Linux alone.
      - Tests of the source rule, each against the fake secondary at `127.0.0.1`:
        - An empty list sends, from the address that the system picks. Break: fail on an empty
          list, and this test fails.
        - A list that names IPv6 alone gives `Failed` for an IPv4 target, with no datagram. Break:
          let the system pick for a family that the list lacks, and this test fails.
        - A list with `127.0.0.1` sends from `127.0.0.1`. It is the control of the two tests
          above and of the next one.
        - An entry that this machine no longer holds gives `Failed`, with no datagram (NT1P-002).
          Break: fall back as `bind_ephemeral` does, and this test fails.
      - What it built. The round is `resolver::notify` (`src/notify.rs`), with `NotifyExchange` and
        `NotifyOutcome`, and `bind_exact` stands beside `bind_ephemeral` in `client.rs`. A list
        with no address of the family is the new `UpstreamError::NoSource`, labelled `no_source`.
        An address that is gone is the error of its bind, `AddrNotAvailable`. Every hard error of
        ICMP is `Unreachable`, on a send as on a read (review A-003): `ConnectionRefused`,
        `HostUnreachable`, `NetworkUnreachable` and `PermissionDenied`. A test of the mapping holds
        each, beside four other errors as its control. Beside the tests above: on Linux,
        a list of `::1`, `127.0.0.2` and `127.0.0.3` sends from `127.0.0.2` each time, and the fall
        back of `bind_ephemeral` fails it, because that picks at random. A budget of no socket
        gives `Failed` with no datagram, and a budget of one serves two rounds in turn. The socket
        keeps to the ports outside `exclude_ports`, and picks again past a port in use: at least
        18 of 20 binds land on the one free port (review A-002). Breaks run: fail on an empty list,
        let the system pick for a family that the list lacks, fall back as `bind_ephemeral` does,
        a seventh send, a reply that ends the round unchecked, `HostUnreachable` left out of the
        mapping, and one pick of a port. Each fails its test.
- [x] `pipeline`: `DnsService::transfer_places`, the places of a transfer that an address and its
      prefix hold now.
      - Tests: two transfers of one address read 2 and 2, a transfer of another address of the
        prefix reads 0 and 1, and a dropped transfer gives its place back. Break: count the prefix
        as the address, and the second test fails.
      - What it built. `transfer_places(IpAddr) -> TransferPlaces`, with the fields `address` and
        `prefix`, read under the lock of the counts of a transfer. The address is read canonical,
        so the IPv6 form of an IPv4 address reads the same, and the test holds it. An IPv6 prefix
        is a `/56`. `pipeline::rate::prefix_of` is public, so the plan of the rounds groups its
        targets by the same rule. The break above fails the test. It reads the counts that the
        limit of the places reads, which `Transfers::place` takes for every transfer, so a place
        alone, a run of an incremental transfer and a version of a whole one each count. A test
        holds the three. Break: count the holders of the versions alone, and it fails.
- [x] `tadoru`: `Rounds`, the plan of the rounds, pure.
      - The states and the transitions of "The states of a round":
        - a newer serial in each state, which waits behind a round in `Sending`
        - change rounds before start rounds
        - places, with each round in `Sending` as one, a burst of 2 and the spacing, for an address
          and for its prefix
        - the bound of 16 in flight, the bound of REFRESH, and the entries that go with a zone or a
          target
      - Tests with instants and places that the test gives, each rule beside its control: a change
        of times alone at one serial starts no round, and a change of the serial starts one. A
        third round of one address waits while two places are taken. When one frees, it starts. A
        round that a reply ended holds its place for 30 seconds. A round of another prefix does not
        wait. A start round waits behind a change round. A round that waits past REFRESH is
        dropped.
      - Test of a newer serial (A-002): a newer serial in `Sending` leaves the round to its end,
        and a round of the newer serial follows with a new ID. Break: cancel the round, and the
        test fails.
      - Test of the places in flight (A-001): 10 zones change at once for a target that never
        answers. Under a paused clock to 120 seconds, at most 2 rounds are in `Sending` at any
        moment. Break: leave rounds in `Sending` out of the count, and up to 10 run at once.
      - What it built. `tadoru/src/notify.rs` holds `Rounds` and the constants of the pacing, and
        `src/notify/tests.rs` the tests. `observe` reads the zones that send, `Sender`, and gives
        the rounds in flight that it cancels, with `Left::Zone` or `Left::Target`. `due` takes
        `now` and a reader of `transfer_places`, and gives the rounds to start, the serials
        dropped, and the next wake. `end` takes `End::Replied` or `End::Other`. A reply that
        matched holds the claim, whatever its code, as the design says. "The states of a round"
        now says what the lines above left open: no `Idle` without a serial, the order for each
        address and prefix (decision 86, review C-001 and A-004), and the drop at REFRESH. Three
        more points:
        - The drop at REFRESH. The property test of the next task found a first version that
          dropped a round after the pass, which held the round behind it to the next wake. Review
          R-NT10-001 asked for a deadline through the jitter: each `Start` carries `deadline`, and
          `Start::send_at` keeps the jitter of the task inside it. Its fix dropped every round at
          REFRESH before the pass, so a zone with a REFRESH of 0 never notified. Review R-NT11-001
          found that, and decision 90 restored the rule above: drop before the pass only past
          REFRESH, and at REFRESH only where pacing holds the round back.
        - `NOTIFY_RECHECK`, one second, is new. It is the wake of a round that a transfer holds
          back. The table of limits holds it.
        - The jitter is the task's, so the plan stays free of chance. The plan uses the clock of
          tokio, and the dev-dependency of `tadoru` gains `test-util` for a paused clock. The
          module is dead code in the binary until the task lands, so it allows `dead_code`
          outside tests.
        Beside the tests above: the burst and the spacing of an address (15 seconds) and of a
        prefix (6 seconds), a transfer of the address or of the prefix, the bound of 16, a newer
        serial that replaces a waiting one, a round dropped at its REFRESH that frees its prefix,
        a start at REFRESH with a jitter cut to keep its deadline, a REFRESH of 0 that sends at
        once beside a held-back round dropped at its REFRESH, a held-back change round that holds back
        its own prefix alone, and a target or a zone that leaves. The tests write the values of
        the design, not the constants that they test (review C-002). Breaks run: cut the round at
        a newer serial, leave rounds in `Sending` out of the count, order by the time of the wait
        alone, no claim, the prefix as the address, no drop, no bound of 16, a dropped round that
        keeps its keys, a start past REFRESH, the drop at REFRESH before the pass, a jitter not cut,
        no keys kept by a held-back round, 17 rounds at once, and a recheck of 2 seconds. Each
        fails its test.
- [x] `tadoru`: a property test of `Rounds`.
      - Random publishes, ends of rounds, places, revisions and times, from a seeded generator.
        Invariants:
        - At most one round runs for each zone and target.
        - A round starts only at a serial that its zone serves at that moment. A round in `Sending`
          at an older serial has the serial of the zone waiting behind it.
        - The latest serial of each zone that sends reaches each target, or is dropped past REFRESH.
        - At most 2 rounds of one address, and of one prefix, are in `Sending` at once.
        - No address or prefix holds more than 2 places, or passes 6 or 12 rounds a minute. At most
          16 rounds are in flight.
        - A round in `Sending` ends only at its own end, or where its zone or its target leaves.
      - Control: a plan that cuts a round in `Sending` at a newer serial fails the last invariant.
      - What it built. `tadoru/src/notify/property.rs`: 300 seeds of 300 steps, each against a
        model that checks every invariant above at each step. Twelve zones notify a pool of
        targets. Half the picks fall on three addresses of one `/24`, one of them on two ports, so
        the places and the starts of one address and one prefix fill. The rest are spread over
        fourteen more prefixes, so more than 16 rounds can be in flight. A round lasts 0 to 130
        seconds, and a third of them end with a reply, which claims a place. A transfer in flight
        has an end of its own, which is no event, as a transfer gives no signal at its end. Two
        checks go past the lines above:
        - The wake is never late. Before each next event, a copy of the plan is read at a random
          instant before its wake, and it must start and drop nothing. It reads the places that
          the plan read last, and also the places of that instant, once the recheck of a
          transfer is past. That check found the defect of the round dropped at its REFRESH,
          which the previous task now holds.
        - A start never comes past REFRESH, its deadline is the end of that REFRESH, and a drop
          never comes before it. A REFRESH of 0 is among the values that a zone draws.
        At the end the zones stop changing, and the run follows the wakes of the plan alone until
        nothing waits or runs. Each target then holds the latest serial of its zone, sent or
        dropped. Two controls break the last invariant on purpose, and at least 40 of 50 runs of
        each must catch it. One cuts the round in flight from outside the plan, with a read of the
        zones that leaves out its target, and every run catches it. The other ends a round in the
        plan before the model ends it, which reaches the arm "ended early" (review A-001). The
        model writes the values of the design table, 2 places, a claim of 30 seconds, 16 rounds
        and a recheck of one second, not the constants of the plan (review C-002).
        Breaks run against the plan, each caught: cut the round at a newer serial inside the plan,
        rounds in `Sending` out of the count, no claim, no drop, no pacing, a waiting serial left
        old, no wake of the pacing, of a claim or of a transfer, no read of the transfers, no
        bound of 16, 17 rounds at once, a recheck of 2 seconds, and a start past REFRESH. Without
        the arm "ended early", its control fails. Two breaks pass the property, and the tests of the previous task catch them.
        Start rounds before change rounds breaks no invariant of the list above. A dropped round
        that keeps its keys is rare, and 2 of 300 seeds caught it before the transfers had ends of
        their own. The run takes about 25 seconds in a debug build.
- [x] `tadoru`: the task of NOTIFY, which the binary does not start yet.
      - It wakes on `Live::zones_changed`, on the time of the plan and on the end of a round. It
        reads the live set and `DnsService::transfer_places`, and feeds `Rounds`. It runs the rounds
        through `exchange_notify`, with the client of the revision in force. The log lines and the
        three metrics.
      - Tests on a `Live` with a fake secondary: a publish that moves the serial sends one NOTIFY
        whose hint is the new serial. A change of times alone sends none. A stopped zone, a stub
        and a zone with an ANAME send none, each beside its control. A target outside `query_from`
        gets no answer section. A revision that takes the target out cancels its round.
      - Test of the warning (A-002): a target that never answers, and a change of the zone each 30
        seconds for 5 minutes, under a paused clock, write exactly one warning. Control: a target
        that answers writes none. Break: cut the round at a newer serial, and no warning comes.
      - What it built. The task is `notify::task::watch` (`tadoru/src/notify/task.rs`), with the
        signature of `learned::watch`: a `DnsService`, the `Live`, and a function that builds the
        client of each revision. It builds the client again only when the revision moves. It
        marks the signal seen before it reads the zones, so a publish during a turn wakes the next
        one. A round sleeps until `Start::send_at`, with a random jitter from `ring`, and then
        reads the clock again. A sleep that woke past the deadline sends nothing, and the round
        ends `dropped` (decision 90). `NOTIFY_WAITS` and `NOTIFY_JITTER` stand in
        `tadoru/src/notify.rs` beside the constants of the pacing, and `Rounds::pending` gives the
        gauge. The task keeps what each target said last, which decides the level of the next
        line. A list emptied by a revision takes the zone out of the plan, so its round is
        cancelled with the reason "the zone no longer sends", and a target taken out of a list
        that stays gives "the target left the list of the zone". The warning of a round that
        failed also names its error. A round whose work stops with no outcome counts as `failed`.
        The tests run under a paused clock with a beat of 10 milliseconds. A paused clock jumps to
        the next timer each time the runtime waits, even for a socket that is ready at once, and
        with no beat the first send of a round came up to 30 seconds late. Beside the tests above,
        a sleep that wakes past its deadline sends nothing, and its control, a sleep that wakes
        before it, sends the whole round. The test of the warning also checks that each round
        sent 6 copies, that the later failures are debug lines, and the counts of the rounds and
        of the datagrams. Breaks run, each caught: no SOA, a serial read from the count of
        records, no check of a stop or of an ANAME, no check of `query_from`, no abort of a
        cancelled round, no read of the clock after the sleep, every line at its first level, and
        the round cut at a newer serial inside the plan. The test of the stub cannot fail by a
        break of the task: a stub is not in the zones of a snapshot. It holds that a stub never
        takes the list of `[zones]`. The two tests that need transfers moved to the next line, so
        that this commit stays near its size.
      - After review R-NT13. A round whose `send_at` is its deadline, as one of a REFRESH of 0,
        sends at once with no read of the clock, because the time since the plan started it is no
        wait of the round (A-001, decision 90). Only a sleep to a `send_at` before the deadline
        that wakes past it sends nothing. `exchange_notify` gains `sent`, which runs after each
        datagram, and the task counts `dns_notify_messages_total` there, so a cancelled round
        keeps its count (R-NT13-001). At a cancel the task aborts the work and keeps the round
        until its join, which decides what it was: work that ended first reports its own outcome,
        and work that the abort stopped is counted `cancelled` (short check R-NT14). The task
        holds the `Live` weakly, so it ends, with its rounds, when the last owner drops the `Live`
        (R-NT13-002). The info line of NOTIMP names a target once, apart from what the target said
        last (R-NT13-004). A line with no error has no `error` field (A-003). The tests and the
        fake secondary tell the rounds apart by their serial, not by their random ID
        (R-NT13-005). New tests, each with
        its control and its break: a round at its deadline on a clock that moved, a `Live` that
        goes, a zone turned off and the zones that this build serves itself under a list of
        `[zones]` (R-NT13-003), NOTIMP then no answer then NOTIMP, the `error` field, a round
        that ended before its cancel, and `dns_notify_waiting` at 2 and at 0 (A-005). The break
        of each: read the clock after a sleep to a deadline, count the datagrams at the end of a
        round, hold the `Live` strongly, no check of `enabled`, no check of the origin, the line
        of NOTIMP by what the target said last, the error with `?`, count the cancel at the
        abort, leave the serial behind a round out of `Rounds::pending`, and a round that
        does not call `sent` (the resolver tests).
- [x] `tadoru`: the tests of the task against transfers, which a fake secondary starts through
      `DnsService::handle_stream`.
      - Test of the places (NT1P-004, A-003): three zones change at once. For each NOTIFY, the fake
        secondary at `127.0.0.1` starts an AXFR through `DnsService::handle_stream` and holds it.
        Two NOTIFY arrive. Both transfers stay open past `NOTIFY_CLAIM`, and at 31 seconds the
        third NOTIFY has not come. When one transfer ends, the third NOTIFY arrives, and its
        transfer is admitted. An unrelated client at `127.0.0.2` that holds two transfers still
        gets SERVFAIL for a third. Break: start rounds with no read of `transfer_places`, and the
        third NOTIFY comes at 30 seconds.
      - Test of best effort (R-NT-001): the target listens at `127.0.0.1`, and its transfers come
        from `127.0.0.2`, which made six starts in the last minute. The round ends `answered`, the
        transfer gets SERVFAIL, and the debug line of the transfer names `127.0.0.2` and the limit
        `starts`. The plan holds the target for none of it: the next change notifies again, and
        the transfer that it leads to, which the secondary asks from `127.0.0.3`, a new address
        inside the 12 starts of the prefix, is admitted. Control: the same with no prior starts,
        where the first transfer is admitted.
      - What it built. The tests are in `tadoru/src/notify/task/tests/transfers.rs`, under the
        paused clock and the beat of the task tests. The fake secondary answers each NOTIFY with
        NOERROR. For a serial newer than the one it holds, it asks for the AXFR through
        `DnsService::handle_stream` of the service that the task reads, so the places that its
        transfers hold are the places that the plan reads. The service runs the settings that
        `build_settings` makes of each revision, and `[zones]` lets `127.0.0.0/8` transfer. Three
        things differ from the plan above:
        - In the test of the places, the secondary holds serial 1, so the start rounds lead to no
          transfer, and the three zones change to serial 2 at 200 seconds. The third NOTIFY has
          not come at `NOTIFY_CLAIM` + 2 x `NOTIFY_JITTER` + 1 second, nor at 90 seconds. With the
          break, no read of `transfer_places`, it comes before the first of these checks in every
          run: a claim ends at most one jitter after 30 seconds, and the third round sends at most
          one jitter after that. The control ends both transfers at once: the third NOTIFY has
          not come at 29 seconds, inside the claims, and comes once they end.
        - The unrelated client is `127.0.1.2`, not `127.0.0.2`. The prefix of a transfer is a
          `/24`, so `127.0.0.2` shares the places of the prefix of the secondary, and its first
          transfer would be refused. It holds two transfers beside the two of the secondary, and
          gets SERVFAIL for a third, with the debug line of the limit `places`.
        - The test of best effort waits for no minute. The plan never reads the starts of a
          transfer, and the pipeline tests the roll of their window, so a wait of a minute of the
          system clock proved nothing about the task. The transfer of the next change comes from
          `127.0.0.3` instead. Its break: a reply claims both places of its target. The NOTIFY of
          the next change then waits 30 seconds for the claim, and the test and its control both
          fail.
- [x] `tadoru`: open NOTIFY in the binary (needs the task of `02-axfr.md` that opens zone
      transfers).
      - The binary starts the task.
      - `manual/zones.md`, `manual/troubleshooting.md`, `manual/observability.md` and
        `manual/rfcs.md`. `manual/zones.md` says three things. The pacing is best effort. A refused
        transfer recovers at the RETRY of the SOA. It states the source rule
        in its words. The words "sends no NOTIFY yet" go from `raw.rs`, the default
        `server.toml`, `manual/configuration.md` and the generated `manual/api.md`.
      - RFC 1996 becomes `partial` in the RFC index.
      - `ROUNDS`, `MESSAGES` and `WAITING` of `tadoru/src/notify/task.rs` move to
        `pipeline::telemetry`, in its lists `ALL` and `COUNTERS`, with a row each in
        `manual/observability.md`, so the manual test holds them (review A-006).
      - Tests: a built server with a list notifies a fake secondary after an update, and a start
        notifies it once. The manual tests pass.
      - What it built. Three commits: the start with the stop, the tests of a built binary against
        a fake secondary, and the tests of the failure points.
        - The start. The task starts after the API bind and the setup check, and before updates.
          The witness stop holds the start order, because a zone that must move waits stopped
          until its move lands, and a stopped zone sends none.
        - The stop. `Notifier` stops first. It sends the stop and waits for each round and for
          the guard. This comes before the doors, the snapshots and the writers.
        - A signal caught during the start. `Stops` listens before the API bind and checks once
          after it. A signal found there starts no NOTIFY and serves no API client. A bind error
          goes through the normal stop, and a second signal ends the process.
        - The source rule and the sockets. `notify::task::clients` builds the client of each
          revision, so a new `outbound_addresses` moves the source of the next round. All
          revisions share one socket budget.
        - The metrics. `ROUNDS`, `MESSAGES` and `WAITING` moved to `pipeline::telemetry`. The
          three zone transfer metrics joined `ALL` and `COUNTERS` there.
        - Q1. A reply with RA set stays invalid, as ADR-313 says. The manual says so.
        - The words "sends no NOTIFY yet" left `raw.rs`, the default `server.toml`,
          `manual/configuration.md` and the generated `manual/api.md`. The manual pages are
          `manual/zones.md`, `manual/troubleshooting.md`, `manual/observability.md`,
          `manual/rfcs.md` and `manual/install.md`. RFC 1996 is `partial` in the RFC index.
        - Tests are in `tadoru/tests/zone_notify.rs` and in the task tests: the serial of a
          restored zone, no list, a failed start, a held API socket, a signal during the start,
          the source, a missing family, a list that names this server, the source of a new
          revision, the shared budget, the stop that waits and the guard.
        - Review. NTBIN-P-001 to NTBIN-P-007 came from the plan pass. The review gave
          R-NTB-001 to R-NTB-005 and A-NTB-001 to A-NTB-003. The short check gave R-NTB2-001
          and R-NTB2-002. Each is fixed with a test and a break that fails it.
        - The wait for each round is held by `a_stop_waits_for_the_drop_of_each_round`, which runs
          on two threads, because a runtime of one thread drops the rounds before the guard runs.
- [x] `tadoru`: a stop signal that comes after the check for a waiting signal and before `run`
      serves its doors goes to the select of `run`, as for a running server. By then NOTIFY can
      run, and the server can serve a waiting API client. Add a second check just
      before the doors serve, with a test that can fail. The third round of review found it.
      - What it built: one check, not two. `start` no longer looks for a stop. `run` looks once,
        after the state of the API is built and just before the doors serve. Only then does it
        call `begin`, which starts NOTIFY, the applier of updates and the timer of the checkpoints,
        in that order. Then the doors and the socket serve. Nothing between the look and the serve
        waits. The line `tadoru started` now comes after the look. A new debug hold,
        `TADORU_TEST_HOLD_IN_RUN`, keeps the start at the top of `run`. The test of a signal there
        runs the test of a signal after the bind with that hold: no NOTIFY, no answer to the
        waiting `PATCH`, and no move of the revision. The control gets all three. Breaks: the look
        before the hold (5 of 5), no look, `begin` before the look, and the serve before the
        look each fail it. `manual/install.md` adds that a waiting dynamic update is not applied.
        Review R-NTS-001 found that `begin` took the lock of the walk, which a reconcile of the
        watcher can hold, after the look. The start now takes that lock for the client of NOTIFY
        before the look, and `begin` waits on nothing. A debug hook, `TADORU_TEST_HOLD_WALK`, holds
        the lock from a thread. The test of a signal now also sends a dynamic update and reads
        the steps of the start at debug: after the signal the update does not apply, the journal
        does not grow, and neither the updates nor the timer start; the control does all of it.
        The start marks the moment it tries that lock (`TADORU_TEST_MARK_WALK`), and the test
        sends SIGTERM only then. It lets the hold go only once `/proc/<pid>/status` shows that the
        handler took the signal, so no step of the test waits for a set time (review
        R-NTS2-001). The run with the walk held fails 5 of 5 where the lock and its mark go back
        into `begin`. The tests that need a debug hold carry `#[cfg(debug_assertions)]`, as
        `start_prune.rs` does.
- [x] `tadoru`: `api::setup::ensure` still returns at a failure with no bounded stop, as the start
      did before this task. Route it through the stop too.
      - What it built: `Stops` listens before the setup token now, right after the snapshots and
        the watcher start. The error of the token goes to the stop as the error of the API bind
        does, so the snapshot, the writers and the bounded stop of the runtime run, and a second
        signal ends the process. No other `?` stands between the start of the snapshots and the
        watcher and `run`. (`Stops::listen` moved to the first lines of the start later, with the
        early stop below, so it is no longer the start of that span.) A start
        that does not go on starts neither the applier of updates nor the timer of the
        checkpoints, as before for the token, so the test of the ledger stamp still sees no timer.
        `manual/install.md` says so. The test `a_failed_start_stops` runs both failures: a SIGTERM
        in the debug hold of the stop ends the process within 5 seconds, and the control ends
        with the error of its step and a snapshot of the cache on disk. Breaks: the error
        returned past the stop, the snapshot not stopped, and the signals dropped before the
        stop each fail it.
- [x] `tadoru`: after the last look for a stop, two steps can still wait. A log line can block on
      a full standard output, and `serve_doors` (`tadoru/src/listeners.rs`) takes the write lock
      of its watch channel. So a stop can wait while NOTIFY sends or an update commits. Make those
      steps non-blocking, or let the stop cut them (review R-NTS-001, short check).
      - What it built: each thread wrote standard output itself, so a reader that stopped reading
        held the whole server, its stop and the thread of the signals. The log now goes through a
        bounded queue of 16 384 lines and 8 MiB, and one thread, `log`, writes it (ADR-326,
        `tadoru/src/logging/pipe.rs`). The thread writes a descriptor of its own with no buffer, so
        the flush of `std::io::Stdout` at the exit has nothing to write (review R-SW-001). A thread
        that logs reserves the bytes of its line before the copy, a growing buffer both of its
        sizes, and hands the line over with `try_send`, so it never waits. A full queue drops the
        new line whole and counts it, and so does a writer that ends in a panic, for each line that
        it held (R-SW-003). The thread of the log writes one warning with the count once the
        queue has room, on its own thread and outside the queue. A filter that hides the warning
        leaves the count for the next one, and `dns_log_dropped_total{reason}` counts every loss.
        Each way out of the start drains the queue for 2 seconds, and a second signal drains it
        for 500 milliseconds before its exit. A drain says `Written` only where every line, the
        warning and the flush went through (R-SW-002). A start whose thread cannot start fails before it
        binds anything. The setup token on a terminal goes through the queue too, outside the log,
        so the thread of the log is the one writer of standard output. The doors keep their state
        behind an `Arc`: `serve_doors` swaps a pointer, and a door copies the state after the read
        lock. The comment of the last look names each step after it, and why none waits. The stop
        of NOTIFY is the return of `Notifier::stop`, and not the signal: an update that commits
        between the two can still notify, as before, and `manual/install.md` says so. The tests
        are those of `logging::pipe` (a held sink, the bounds of lines and of bytes, reservations
        of 8 threads, the warning under a filter, the drain, failed and cut writes, a panic of the
        writer, a seeded schedule), `tests/log_stuck.rs` (a full pipe, a second signal, a paused
        pseudoterminal with the token, a writer that cannot start), the hold after the stop of
        NOTIFY in `tests/zone_notify.rs`, with a full pipe too, and a door that waits after
        `forget_doors`. Each break of the plan and of the review fails its test.
- [x] `tadoru`: standard error is outside the queue of the log. The panic hook and the last error
      line of `main` write it at once, so a reader of standard error that stops reading can still
      hold the process at that moment. Give them a bounded path too, or say in ADR-326 why not
      (decision 129, M4).
      - What it built: a bounded path, because the hold was not a moment. The hook of std writes
        before the unwind, with every lock of the thread held and the backtrace lock of std taken,
        so a stuck reader held them for good. ADR-327 supersedes point 9 of ADR-326. One thread,
        `errors`, writes a descriptor of its own for standard error (`tadoru/src/logging/errors.rs`),
        and the server path installs a hook that hands it the message. A caller waits for its own
        message 1 second at most. A panic does not wait where the write in progress began a second
        ago or more: the state is read from the writer's own start time under its lock, and no
        flag of a stall is stored, so the race of a stale flag (Codex plan pass SE-P-002) has no
        code to break. The last line of a failed start waits its own second, after the drain of
        the log, and is formatted into its bound (review R-SE-002). Nine slots of 64 KiB bound the
        messages, a slot is taken before a message is made, a message that fits is whole
        (R-SE-003), and a long payload or backtrace is cut on a character after the head
        (SE-P-005). A message dropped for want of a slot is counted, and the next one says the
        count (A-SE-004). The hook reads the flag of the thread `errors` before it makes anything
        (SE-P-004), keeps the form and the thread id of std, reads `RUST_BACKTRACE` as std does,
        and shows the frames of the short backtrace that std shows (A-SE-003). A thread `errors`
        that cannot start, or a copy of standard error that a limit of open files refuses, ends
        the start with status 1 and writes nothing (SE-P-001, R-SE-004). The guarantee is on the
        wait, not on the whole hook, and std's own writes of a fatal error stay outside it
        (SE-P-003, SE-P-010).
        The tests are those of `logging::errors` (a held sink, a timeout and its completion, a
        newer held write, the slots, refused and cut writes, the writer itself, a writer that
        ended, eight at once, the cuts and a line that fits, a last line never made whole, the
        filter of the short backtrace, the bounds in the manual, and the installed hook in a child
        process) and `tests/log_stuck.rs` (a failed start and a panic at a full standard error, the
        drain of the log during the unwind of a panic, the form of the message and its short
        backtrace, a writer that cannot start, no descriptor left, and the second signal with both
        streams full). Each break that has code to break fails its test.
- [x] `tadoru`: a SIGTERM before `Stops::listen` ends the process at once, with no stop, while the
      journal replay, the moves of the serial witness, the prune and the load of the blocklists
      run. Listen right after the runtime is built, or narrow the sentence of
      `manual/install.md` about a signal during the start (review A-NTS-OLD-1).
      - What it built: `Stops::listen` runs right after the log is up. A thread of its own, with a
        runtime of its own, hears each signal, so a signal is heard during a step and after the
        runtime of the server stopped (review R-ES-003). The first one is recorded, with the line
        `asked to stop, so the server stops after the step that runs`. The second one ends the
        process, and so does the first one once the stop began (`Stops::begin_stop`).
        `Stops::pending` reads the streams of the thread under their lock, with no wait for a
        signal, so a signal that the driver marked counts before the thread runs (review R-ES-001).
        The look can wait for that lock, which the thread holds only for reads that never wait. A
        signal in the moment between its delivery by the kernel and the broadcast of a driver of
        tokio is seen by the next look, not by the one that runs: tokio gives no earlier hold of it
        (R-ES-001 stays partial on that). Each signal that a stream gives is one receipt, whoever
        reads it, so the thread never reads again the first one, on which `Stops` began the stop
        (review R-ES2-001, and task 6c of `11-console-parity/04-logs-and-stats.md`).
        The start looks for a stop after each step that can take long: the open of the config
        manager, the serial witness, the recovery, the adoption, the pass over the config root,
        the replay of the journals, the moves of the serial witness and the prune. On a stop it
        takes `stopped_early`: the line `stopping before the start ends`, the bounded stop of the
        runtime, the drain of the query log, and exit status 0. Those steps write and commit each
        on its own, so each one finishes, and a cut between two of them is what the recovery of the
        next start settles. The load of the blocklists writes nothing, so a signal cuts it. The
        look in `run` stays the last one. `manual/install.md` says all of it. The test
        `an_early_stop` runs five cases, each with a control:
        - a SIGTERM in the debug hold `TADORU_TEST_HOLD_EARLY` before the replay: the replay
          finishes, the start stops with success before the step `published`, and a third run
          recovers nothing and serves the serial of the update;
        - the same with the collector of the signals held before its first read
          (`TADORU_TEST_HOLD_COLLECTOR`, which replaced `TADORU_TEST_DELAY_FORWARD` in task 6c);
        - a SIGTERM in the hold `TADORU_TEST_HOLD_IN_LOAD`, inside the load of the blocklists:
          the start stops while the load is still held (review R-ES-002);
        - a second SIGTERM in the hold `TADORU_TEST_HOLD_AFTER_RUNTIME`, after the runtime
          stopped: the warning and status 1;
        - one SIGTERM that the look reads while the collector is held, with the stop held after
          the runtime: once the collector goes on, no warning, and only a second SIGTERM gives
          status 1.
        Breaks: the hold before the listen, no look after the steps, a look that reads the record
        alone, the load with no look at a signal, and a thread that no longer hears after the stop
        began. Each fails its case 3 of 3.
- [x] The differential test, `differential/run.sh --secondary`, with NOTIFY (needs the task above
      and the differential task of `02-axfr.md`).
      - BIND runs as a secondary of a zone of the fixture with a refresh of one day. An update moves
        the serial, and BIND holds the new serial within 10 seconds. Its log shows the NOTIFY.
      - What it built: `--secondary` now does it in its copy of the fixture. `example.test` gets a
        REFRESH of 86400 and `notify = ["127.0.0.1:<theirs>"]`, and `node.toml` gets
        `outbound_addresses = ["127.0.0.1"]`. So the NOTIFY leaves from the address that BIND
        knows as the primary, and `sockets.py` finds no socket of this server beyond loopback.
        After the check of the sockets, `tadoru zone change` adds `notified.example.test`. BIND
        must hold the new serial within 10 seconds, log `notify from 127.0.0.1#...: serial N` of
        that serial, and answer the new record. Then the questions run at the new serial. The
        control, `run.sh --notify-control`, writes no notify list: this server moves the serial,
        and BIND must keep the old one for the 10 seconds and log no NOTIFY. The workflow runs it
        too. `tadoru/tests/differential.rs` holds the fixture to it: the zone of `NOTIFIED`
        holds no ANAME and the SOA line that the run rewrites, and no file of the fixture names
        `notify` or `outbound_addresses`. Here, with BIND 9.20.30, BIND moved from serial 1 to 2
        in under a second, and 60 of 60 questions agreed with 3 left out. The control held. With
        the notify list taken out, `--secondary` fails with BIND at serial 1 after 10 seconds.
- [x] `api`: `GET /api/zones/{id}` answers the notify list of the zone, `null` where it takes that
      of `[zones]` (with the task of `02-axfr.md` that answers the rules of a zone).
      - What it built. `ReplicationRow`, the `replication` of a primary zone, gains `notify`, a
        list of strings read from `Overrides::notify` of the zone that runs, `null` with no key
        and `[]` for `notify = []`. The field is required and nullable. Each target is written
        with its port, as `GET /api/server` writes `zones.notify`, a form that `notify::kept`
        reads as the list of the file. `manual/api.md` is generated again, and
        `manual/configuration.md` says how to read the list.
      - Tests: with a target in `[zones]`, a zone with two targets of its own, one with
        `notify = []` and one with no key answer the two targets in order with their ports, `[]`
        and `null`. Each of the three zones holds another state of its rules of transfers. A stub
        zone has no `replication`, and the structure of the schema holds the field as required
        and nullable. The test of a read sent back as a `PATCH` now reads the list from this
        field. Breaks: `notify: None`, a filter that drops an empty list, `Some` of `[]` for no
        key, the targets in reverse, and `nullable = false`.
- [ ] `config`: `notify_from` in `zone.toml` of a secondary and in `[zones]` (needs the secondary
      kind of `09-secondary-zone-types.md`).
      - In the forms of `query_from`, 64 entries at most, replacing the list of `[zones]` whole. A
        primary and a stub refuse it with the message of a key of a secondary.
      - Test of the warning (R-NT-002, A-004): `0.0.0.0/0`, `10.0.0.0/8` and `2001:db8::/32` warn.
        Controls: `192.0.2.0/24` and `2001:db8::/64` do not. Break: use the bound of a transfer
        rule, `/8`, and the test of `10.0.0.0/8` fails.
- [ ] `pipeline`: the answer to a NOTIFY (needs the secondary kind and the refresh of
      `09-secondary-zone-types.md`).
      - The route of opcode 4 before `decide`, where `with_notifies` is set, and the checks of
        "The receiving side".
      - The slot of each zone with its merge in one direction, the commit before the answer, the
        wake as one watch, and `DnsService::with_notifies`.
      - The row of the query log, the debug line, `dns_notify_received_total` and the reason
        `notify`.
      - Tests, the denial first (NT1P-001): a stranger at the apex of a secondary, at a primary and
        at no zone, each with no answer over UDP and REFUSED with code 18 over TCP, and no wake.
        Beside them, the allowed primary gets NOERROR over UDP and over TCP, and one wake. A sender
        inside `notify_from` is allowed. A response gets no answer.
      - Test of the profile (NT1P-007, C-002): AA clear, an RCODE of 2, and TC, RD, RA and Z each
        set alone get no answer and no wake, over UDP and over TCP. The conforming control gets
        NOERROR. Break: drop the check of RCODE, and its test answers.
      - Test of the slot (NT1P-005): a NOTIFY with a hint that differs, then one with the hint of
        the serial held, leads to one check. The control, the equal hint alone, leads to none.
      - Test of the commit (NT1P-006): with the receiver of the wake dropped, an allowed NOTIFY gets
        no answer. With a live receiver, it gets NOERROR and one wake.
      - Test of the wake (C-006): with the refresh stalled, 1,000 allowed NOTIFY leave one slot and
        one pending wake. The refresh drains them with one check, and a later NOTIFY still wakes it.
        Break: send each wake on an unbounded channel, and the test counts 1,000 queued wakes.
      - Test of the route (A-005): a service with no `with_notifies` answers an allowed NOTIFY with
        NOTIMP. Control: the wired service answers NOERROR.
      - `manual/query-log.md`, `manual/troubleshooting.md` and `manual/observability.md`. RFC 1996
        stays `partial`, until the NOTIFY downstream of `09-secondary-zone-types.md` (C-003).
- [ ] `pipeline`: the fuzz target `pipeline` gains NOTIFY messages (needs the task above). Over UDP
      a stranger gets no answer, over a stream REFUSED or FORMERR, and it wakes nothing. A 60-second
      smoke run.

## Testing

- **Nobody by default.** A server with no `notify` sends no datagram after an update. A fake
  secondary on `127.0.0.1` sees nothing, while its control, the same server with `notify =
  ["127.0.0.1:5399"]` and an empty `outbound_addresses`, gets one NOTIFY. The wait of the
  test is longer than the jitter and the first wait of a round.
- **The wire.** Every request that a test gets is read through `Received::read`: opcode 4, AA set,
  one question at the apex of type SOA, and the SOA of the new serial in the answer section.
- **Only a new serial.** A change of times alone and a checkpoint of marks send nothing. A sweep of
  aging that removes a record sends a NOTIFY of the new serial.
- **Only the latest.** Three updates in one second send rounds whose last one carries the third
  serial, and no round starts at a serial that the zone does not serve any more.
- **Retries.** A fake secondary that drops the first two requests gets three, each with the same ID.
  One that never answers gets six, never a seventh, and the log holds one warning.
- **NOTIMP and REFUSED.** A reply of NOTIMP ends the round after one send. A reply of REFUSED with
  the question ends it with a warning. A reply with no question ends nothing.
- **The places.** Three zones change at once, and a secondary holds each transfer past the claim
  of 30 seconds. The third NOTIFY waits for a free place, each zone transfers in the end, and an
  unrelated client stays at 2 places. A target that never answers has at most 2 rounds in flight.
- **Best effort.** A secondary whose transfers come from another address, past its starts, gets
  SERVFAIL for the transfer. The debug line names the client and the limit, and the next change
  notifies it again.
- **A newer serial waits.** A target that never answers, with a change each 30 seconds, gets
  rounds that each run to their end, and one warning.
- **The stops.** A zone that the witness stops sends nothing until it serves again.
- **The secondary.** `differential/run.sh --secondary`: BIND, with a refresh of one day, holds the
  new serial within 10 seconds of an update.
- **The receiving side** (after `09-secondary-zone-types.md`). A manual check, not a gate:

  ```bash
  # From a host that is not a primary of the zone: no answer over UDP,
  # REFUSED with code 18 over TCP. dig sends opcode 4 with +opcode=notify.
  dig +opcode=notify @127.0.0.1 -p 5300 example.com SOA
  dig +tcp +opcode=notify @127.0.0.1 -p 5300 example.com SOA
  ```

- **Fuzz.** `notify_read` in `crates/dns-proto/`, for 60 seconds with no failure:

  ```bash
  cargo +nightly fuzz run notify_read fuzz/corpus/notify_read fuzz/seeds/notify_read \
    fuzz/regressions/notify_read -- -max_total_time=60
  ```

## References

- [RFC 1996](https://datatracker.ietf.org/doc/html/rfc1996) - A Mechanism for Prompt Notification
  of Zone Changes (DNS NOTIFY).
- [RFC 1034](https://datatracker.ietf.org/doc/html/rfc1034) section 4.3.5 - the refresh, retry and
  expire of a secondary.
- [RFC 1995](https://datatracker.ietf.org/doc/html/rfc1995) section 2 - stable storage before an
  answer sends a change.
- [RFC 8914](https://datatracker.ietf.org/doc/html/rfc8914) - Extended DNS Error 18.
- [RFC 8945](https://datatracker.ietf.org/doc/html/rfc8945) - TSIG, `05-tsig.md`.
- `02-axfr.md` - the rules of a transfer, its limits, and the task that opens transfers.
- `03-ixfr.md` - what a secondary asks after a NOTIFY.
- `01-serial-witness.md` - the serial that a NOTIFY names.
- `09-authoritative-zones/08-zone-defaults.md` - `[zones]`, `query_from` and the refresh of a zone.
- `09-authoritative-zones/09-acme-dns01.md` - the DNS-01 wait, which NOTIFY makes short.
- `09-authoritative-zones/07-zone-types.md` - the primaries of a stub, whose form `notify` takes.
- ADR-007, ADR-068, ADR-092, ADR-156, ADR-190, ADR-191, ADR-192, ADR-303, ADR-310, ADR-313 and
  ADR-314.
