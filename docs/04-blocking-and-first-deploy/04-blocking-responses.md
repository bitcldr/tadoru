# Blocking Responses

Tracked in [#35](https://github.com/bitcldr/tadoru/issues/35).

## What

What the server answers for a name a rule blocks. The default is the null address, which is
`0.0.0.0` for an A query and `::` for AAAA, and an empty answer for every other type. An
operator can choose NXDOMAIN instead, or an address of their own.

This feature also holds the three things that go with a blocked answer: the short lifetime
on it, a TXT question that explains it, and the two ways to turn blocking off. One is a list
of client addresses that are never blocked. The other is a timer, for an operator who has
something broken in front of them and wants to watch it work.

## Why

The answer is the part a client sees, and the wrong shape of it breaks things that the
blocking was meant to help.

An address answer is the quiet one. A browser asks for an advertising host, gets `0.0.0.0`,
fails to connect, and draws the page without it. NXDOMAIN is the honest one, and some clients
treat it as a broken resolver and go looking for another: a browser with its own encrypted
resolver falls back to it, and a phone with a hard-coded resolver stops using this one at all.
Neither is right for everybody, so the shape is a setting with a default that breaks the
least.

The lifetime matters as much as the shape. A blocked answer cached for an hour by a phone is
an hour of an operator unblocking a name and nothing happening. So a blocked answer lives for
seconds rather than minutes, and this file says why that is not a cost worth saving.

## Spec

Three documents carry the rules this feature has to keep.
[RFC 1035](https://datatracker.ietf.org/doc/html/rfc1035) has the message shape.
[RFC 2308](https://datatracker.ietf.org/doc/html/rfc2308) says what a negative answer is.
[RFC 8020](https://datatracker.ietf.org/doc/html/rfc8020) says what NXDOMAIN means for the
names under the one asked for.

### The four modes

`blocking.toml` carries the mode, and this feature carries one for the whole server.
`06-client-groups.md` makes it a setting per group, which needs the groups it builds. Until
then every blocked answer is the same shape, and the `block_group` column of the log row says
`default`. Review found the first draft claiming per-group modes two features before groups
exist.

| Mode       | A                      | AAAA                   | ANY                      | Any other type  |
| ---------- | ---------------------- | ---------------------- | ------------------------ | --------------- |
| `zero`     | `0.0.0.0`              | `::`                   | Both addresses           | An empty answer |
| `nodata`   | An empty answer        | An empty answer        | An empty answer          | An empty answer |
| `nxdomain` | NXDOMAIN               | NXDOMAIN               | NXDOMAIN                 | NXDOMAIN        |
| `address`  | The address configured | The address configured | The addresses configured | An empty answer |

A transfer request, of type AXFR or IXFR, is not in the table. The first draft of this feature
gave it a column saying REFUSED for every mode, which read as a mode decision. It is not one:
`10-local-zone-lite.md` refuses a transfer in the policy step, above the blocking test, for every
name. The log row for it carries no rule, because no rule refused it.

`zero` is the default. It is what common blockers answer by default, and it is the one
that keeps a client talking to this server.

`nodata` answers nothing for every type, including the address types. It is the fourth mode
because a blocker rule can ask for it (`;reply=NODATA`), and mapping that onto `zero` would answer
`0.0.0.0` where the operator's old server answered nothing. Review found that in
`07-regex-rules.md`.

A zone transfer is refused rather than answered. This server holds no zone for a blocked
name, so it has nothing to transfer. REFUSED is what a server says about a transfer it does
not serve. An ANY question is answered with the address records the mode gives, which is
what a client asking ANY about a blocked name can use.

An empty answer is NOERROR with no records, which
[RFC 2308](https://datatracker.ietf.org/doc/html/rfc2308) section 2.2 calls NODATA. It says
the name exists and holds nothing of that type. This server does not know whether the name
exists, so that is a statement of policy rather than a fact it looked up. It is chosen because
it breaks the least: a blocked MX query gets an empty answer rather than an address that is not
a mail server. `nxdomain` is there for an operator who wants the other statement, and review
was right that calling NODATA "the truth" was wrong.

`address` takes one IPv4 address, one IPv6 address, or both. With only one of the two
configured, the other type gets an empty answer. A server answering an A record for an AAAA
question is a server nobody can debug.

### What NXDOMAIN costs, written down

NXDOMAIN says the name does not exist, and
[RFC 8020](https://datatracker.ietf.org/doc/html/rfc8020) says a resolver can take that as
"and nothing under it exists either". A client that follows it caches the whole subtree as
missing. So `nxdomain` blocks harder than `zero` and it also breaks harder, because one
blocked name can take a name under it that nobody blocked.

There is a second cost, and it belongs to the missing SOA below. A negative answer that is not
authoritative and carries no SOA is one an old forwarder can retry. A forwarder that retries
and gives up answers SERVFAIL to its own client. A modern stub takes the response code
and stops.

The mode is still offered, because some clients handle NXDOMAIN better than a dead address.
An operator who chooses it is choosing those two trades, and these paragraphs are what tell
them which trades they are.

### The answer is not authoritative and not signed

Three flags and one absence, each with a reason.

The AA bit is clear. This server holds no zone for the blocked name, and setting the bit
claims otherwise. `10-local-zone-lite.md` is where AA belongs, for names this server really
is authoritative for.

The RA bit follows the server's own setting, the same as any other answer. A blocked answer
is not a statement about whether recursion is offered.

No SOA record goes in the authority section, and that is deliberate. A SOA is what lets a
client cache a negative answer for the SOA's minimum. Caching a blocked answer is what makes
unblocking slow. The cost is stated: a client that wants to cache the NODATA has nothing to
cache it by, so it asks again. This server answers from memory, so asking again is cheap.

One consequence follows and the first draft missed it. A negative answer carries no record, so
it carries no lifetime either. `answer_ttl_seconds` is therefore the lifetime of the
address records and of the TXT report. A NODATA or an NXDOMAIN from this server has no
lifetime at all. That is the same decision read from the other side: nothing negative is cached, so
nothing negative has to expire. Review found the contradiction between the missing SOA and a
test that asserted a TTL on a negative answer.

A blocked answer carries no DNSSEC records and cannot. The name it is about is often inside a
signed zone, so a client with the DO bit set gets an answer it cannot validate. A validating
client treats that as bogus and reports a failure rather than an advert. That is the cost of
blocking a signed name, and every blocker pays it. Phase 07 says what a validating resolver
does with its own blocked answers.

### The lifetime is short on purpose

`answer_ttl_seconds`, default 2.

Two seconds is what a common blocker uses, and the reason is the same here. An operator adds an allow
entry for a name their television needs, and a client holding a 300 second answer keeps
failing for five minutes. With two seconds it works before they finish reading the page.

The cost is one query per client per two seconds for a name that stays blocked. A blocked
answer is built from memory with no upstream, so the cost is a few microseconds of one worker.
That is the trade, and it is the right way round for a home network.

An operator with a large network and a noisy client can raise it. The setting is bounded to
86400 seconds, because a blocked answer that outlives a day outlives most reasons somebody
had for it.

### A TXT question explains the block

A TXT query for a blocked name answers a single string saying what blocked it:

```
$ dig @127.0.0.1 ads.example.com TXT +short
"blocked by tadoru: list hagezi-pro, rule ads.example.com"
```

That is the fastest way to answer "why is this blocked" from a client that cannot read the
query log. The reference server does the same thing, and an operator moving from it looks for this.

The string names the list and the rule, and it names nothing else. The group is deliberately
absent. Whoever asks gets this answer, so a group called `kids` in it tells a device in the
house which policy the house put it under. Review raised the leak, and the answer is to say
less rather than to set it behind a switch.

One TXT character string holds at most 255 octets
([RFC 1035](https://datatracker.ietf.org/doc/html/rfc1035) section 3.3.14). An ordinary rule
fits it with room, but the longest name and the longest source id together do not. A rule too
long for it is cut, and the string ends with `...`, so nobody reads a cut rule as the whole one.
The report is never split into two strings, because a client reading the first string alone
reads half a sentence.

The report is on by default, and `block_report = false` turns it off. Off, a TXT question gets
whatever the mode says for a type it has no answer of its own for. That is an empty answer
under `zero`, `nodata` and `address`. It is NXDOMAIN under `nxdomain`.

The report answers ahead of `nxdomain`, so a TXT question about a name that mode denies gets
the report instead. RFC 2308 negative caching is keyed on the name, not the type. A resolver
that cached the NXDOMAIN from an earlier A query can still answer a later TXT query from that
cache, without asking again. This server sends no SOA either way. A resolver that follows RFC
2308 does not cache the NXDOMAIN at all, and reaches the report on its next query. One that does
not is hiding the report behind a cache it had no signal to keep. That is the same cost
`nxdomain` already carries above.

### Clients that are never blocked

```toml
[blocking]
bypass = ["192.168.1.10", "192.168.10.0/24"]
```

An address or a subnet in `bypass` is answered as though no rule matched. It is the smallest
form of the client model in `05-client-identity.md`. It is in this feature because a first
deploy needs one machine that keeps working while the rules are tuned.

The general answer is a group with no sources, which `06-client-groups.md` builds. `bypass`
stays because it is one line in a file and it does not need a group.

A prefix of zero is allowed here, and `clients.toml` refuses the same prefix. The difference is
deliberate. ADR-032 reads `bypass = ["0.0.0.0/0", "::/0"]` as the durable way to stop blocking for
everybody, and that is half of the argument for letting the disable switch be called over the
socket with no account. A review read the entry as a typo that turns blocking off by accident. It
is that as well, and the manual says so, but refusing it takes away a tool a decision is built on.

One entry is refused. It is an IPv4 range written as an IPv6 one. A client of `::ffff:192.168.10.0/120`
arrives as an IPv4 address, and `IpNet::contains` answers no across families. So such a line
reads like a rule and matches nothing, which is worse than a refusal at the file.

One function in `config::check` refuses it, and every list of client rules calls it: `bypass`
here, `allow_recursion`, and the three selectors of `clients.toml`. Not `IpNet::parse`, which
was the first fix and the wrong place. `server.toml` names the mapped space itself, to refuse a
`rebind_inside` entry that reaches into it. A type that cannot hold the space cannot describe it
either. Review found the spelling walking into a bypass list, and the test that names the space
found the first fix.

A bypassed client's query is logged like any other, and the row says why it was not blocked.
Empty block columns cannot say that, because a query nobody blocked has empty block columns
too. So the query log gains one column in this feature, `policy`, holding `applied`,
`bypassed` or `disabled`. `06-client-groups.md` adds a fourth value, `group-off`, for a group
that tests nothing. It is an append-only migration on `telemetry.sqlite`, which is what
`03-config-store-and-api/08-state-stores.md` already does for a schema change. Review found that the first
draft claimed an answer the row cannot give.

### Turning blocking off for a while

```bash
# Off for ten minutes, then on again with no further command.
tadoru blocking disable 10m

# Off until somebody says otherwise.
tadoru blocking disable

# On again now.
tadoru blocking enable
```

This is runtime state rather than configuration, and it lives in memory. A restart therefore
turns the switch back on, whatever the timer said. Blocking resumes only where the setting
`enabled` of `blocking.toml` is true (ADR-337). That is the safe direction: a server that comes
up with blocking off, because somebody typed a command last week, is a server nobody notices
is not blocking.

The switch is three states rather than a number with a special value:

```rust
/// Whether blocking is on, and until when it is not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Switch {
    On,
    OffUntil(Instant),
    OffUntilRestart,
}
```

An `ArcSwap<Switch>` holds it, which is how the query path already reads a published value
(`03-config-store-and-api/07-hot-reload.md`). The first draft used an atomic integer with zero
meaning "on". That has no state for "off until somebody says otherwise", and it makes a
sentinel out of a number. Review was right that ADR-011 rules that out.

Nothing owns a timer. `OffUntil` expires by being read. A request compares the
deadline with the time now, and the switch is on again once the deadline is behind it. Blocking
is in force again where the setting `enabled` is true (ADR-337). No task needs cancelling when an operator enables
early, and no timer leaks when they disable twice. The first request past the deadline
writes the log line that says the switch is on again. `/api/health` computes the same answer for a
reader who asks first.

The gauge is not written on that read. `report_switch` in the binary samples it every ten
seconds, beside the cache and blocklist gauges. Review found the reason: a disable on a quiet
server left the gauge reading 0, because the value changes while no request arrives. That is the
case the gauge exists for, so the query path is the wrong writer for it.

A timed disable is bounded to 24 hours. An untimed one has no bound and it is deliberate: an
operator debugging a broken device needs blocking off until they say otherwise, and taking that
away sends them to a bigger hammer. What makes it safe is that it is loud. `/api/health` says
it, `tadoru blocking status` says it, `dns_blocking_disabled` is 1, and a restart ends it.
The first draft claimed the durable alternative was a configuration setting, which does not
exist, and review found that too.

> Note (ADR-337): the setting now exists. `enabled = false` in `blocking.toml` turns blocking off
> as a revision that a restart keeps. The switch in memory of this section stays as it is. Blocking
> is in force where the setting is `true` and the switch is on. Each status, log line and metric
> names the state that it reports: the setting, the switch, or blocking in force. An enable while
> the setting is false turns the switch on, and says that the setting keeps blocking off.

`/api/blocking/state` reads and writes the switch. It is an operator route on the socket, so it
belongs in the ADR that `02-atomic-list-compilation.md` asks for: ADR-025 admits the kernel's
word about a caller for the configuration and revision routes only, and this is a third route
that needs naming. The audit trail for a disable is the log line with the caller's uid. The switch is not a
revision, so it has no audit row of its own.

### What the query log row carries

The columns exist and are empty until this phase
(`03-config-store-and-api/11-query-log.md`).

| Column         | Holds                                                               |
| -------------- | ------------------------------------------------------------------- |
| `source`       | `blocked`                                                           |
| `policy`       | `applied`, `bypassed` or `disabled`, and `group-off` from a group   |
| `block_group`  | The group whose policy applied, `default` where none claimed it      |
| `block_origin` | `source`, `baseline`, `group`, `regex`, `canary` or `private-relay` |
| `block_list`   | The source id, where the origin is a source. Empty otherwise        |
| `block_rule`   | The rule, as `name`, `*.name`, or the pattern of a `[[regex]]` rule |
| `block_name`   | The name that matched, where it is not the name asked for           |

`block_rule` is the rule as this server holds it rather than the bytes the publisher wrote. The
compiled sets keep normalized names, so `0.0.0.0 Ads.Example.COM` and `||ads.example.com^`
both read back as `*.ads.example.com`. Review found the first draft promising the publisher's
own spelling, which nothing on disk can give.

`block_origin` is a typed column rather than a word inside `block_list`. A source called
`baseline` collides with a word, and `block_list` was built to mean "which list matched"
(`06-client-groups.md`). Review found both, and two columns are the answer.

`block_name` stays empty in this feature. It is for `08-cname-cloaking.md`, where the name that
matched is further along an alias chain.

Privacy comes first where the two meet. `store_names = false` means no row carries a name
(`03-config-store-and-api/12-privacy-levels.md`), and a rule is a name. So with that setting
the row carries `policy`, `block_group`, `block_origin` and `block_list`, and nothing else about
the block. `block_origin` names a kind of rule rather than a name. Neither switch clears
it, so the row still says what matched where the rule itself is gone.
Review found that a blocked row otherwise puts back exactly what that setting removes. The
pipeline already holds a test that no column carries the name.

### The metrics

- `dns_blocked_total{group,source}` - the counter a person watches, from
  `02-atomic-list-compilation.md`.
- `dns_blocking_disabled` - 1 while blocking is off, so a dashboard shows it.

## Design

Crate `pipeline`. The blocking test from `01-blocklist-engine.md` returns a `Decision`, and
this feature turns a `Blocked` decision into an answer.

```rust
/// What to answer for a blocked name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Blocked {
    /// The null address for A and AAAA, and NODATA for everything else.
    Zero,
    /// NODATA for every type, which a blocker rule can ask for.
    NoData,
    /// NXDOMAIN for every type.
    NxDomain,
    /// This address for its own family, and NODATA for the other.
    V4(Ipv4Addr),
    V6(Ipv6Addr),
    /// One of each.
    Both(Ipv4Addr, Ipv6Addr),
}

impl Blocked {
    /// The answer for one question, built without an allocation for the common case.
    fn answer<'a>(self, request: &Message<'a>, matched: &Matched, ttl: Ttl) -> Answer<'a>;
}
```

`Blocked` is variants rather than a mode plus optional addresses. So "NXDOMAIN with an address
configured" and "an address mode with no address" are not states the code has to explain.
Review found the second one in the first draft's type.

The answer is built with the message writer the pipeline already uses for its compiled-in
names. So a blocked answer goes through the same size and truncation path as any other. One
over UDP with a small payload size truncates like anything else, rather than being a special
case somebody has to remember.

### Where the disable switch lives

The `ArcSwap<Switch>` above, read once per request beside the policy. One atomic load, no lock,
and the same shape the configuration snapshot uses. A request that reads a value a nanosecond before it
changes answers the way the request before it did. That is what every published value in this
server already promises.

## Tasks

- [x] `Blocked` and its modes. The `zero` mode arrived with the blocking test in
      `01-blocklist-engine.md`, with the per-type table above: A, AAAA, both for ANY, an empty
      NOERROR for every other type, and a refused transfer. `nodata`, `nxdomain` and `address`
      fill out the rest. `Blocked` lives in `core`, not `blocklist`. `config` and `pipeline` both
      need it, and neither depends on the other. So it settles once by the read of
      `blocking.toml` rather than by either crate on its own. `06-client-groups.md` names the
      same home ahead of this task.
      `mode` is the setting that chooses one, with `block_v4` and `block_v6` for `address`. The
      server refuses either address where `mode` is not `address`. It also refuses `address` with
      neither set. A setting it does not act on is a setting that lies.
      A transfer stays refused whatever the mode is. This server holds no zone to transfer either
      way.
- [x] `answer_ttl_seconds`, default 2, bounded to 86400, with its row in
      `manual/configuration.md`. It is the lifetime of the address records today. The TXT report
      below will use the same number once it exists, and a negative answer carries none either way.
- [x] The flags and the absent SOA, with the reasoning in a comment that names this file. A test
      reads a positive and a negative blocked answer, because a SOA is what a client caches on a
      negative one.
- [x] The TXT report, on by default, naming the list and the rule and not the group, cut to
      255 octets with `...`. It runs ahead of the mode, which is why `nxdomain` answers NXDOMAIN
      for TXT only where the report is off. An entry of the operator's own belongs to no list. The
      string names it `blocklist::telemetry::OWN_ENTRIES` in place of one, the same word the
      blocking counter already uses for the same case.
- [x] `bypass`, by address and by subnet, and a log row with no block columns for a bypassed
      client. `IpNet` lived in `core`, the same reason `Blocked` does, and moved to `dns-proto`
      with ADR-073. `config` settles one where the file is read, and `pipeline` asks whether a client's address falls inside one,
      on every query. `05-client-identity.md` already names this shape `IpNet` and needs it
      canonical. `parse` refuses an address that holds a bit outside its own prefix, rather
      than rounding it down. `policy` below is what lets the row say `bypassed` rather than
      empty.
- [x] The disable switch: `Switch` in an `ArcSwap`, lazy expiry, `tadoru blocking disable
    [duration]`, `enable` and `status`. A timed disable is bounded to 24 hours and an untimed
      one is not. `Switch` lives in `core`, the same reason `Blocked` does. `pipeline`
      reads it on every query and `api` writes it, and one crate must not depend on the other.
      The command line has no offline form of any of the three. The switch is memory a running
      server holds, with no file behind it, so a stopped server has nothing to reach.
- [x] `/api/blocking/state` for the switch, a `GET` that reads it and a `PUT` that changes it.
      ADR-032 extends ADR-025 to name this route, the way ADR-031 named the blocklist routes.
      The peer credential proves an operator here because the uid already holds this power in a
      wider form. Somebody who edits `blocking.toml` writes a bypass list that covers every
      address, and that stops every block until another revision. The route grants the bounded
      form of the same power, in memory and ended by a restart.
- [x] The query log row: `source`, `block_group` as `default`, `block_list`, `block_rule` as
      this server spells it, and nothing name-bearing where `store_names` is false. The three
      columns are on `/api/queries` as well, and the privacy filter clears `block_rule` beside
      the name rather than clearing the list and the group, which carry no name.
- [x] The `policy` column on `telemetry.sqlite`, as an append-only migration, holding
      `applied`, `bypassed` or `disabled`. `06-client-groups.md` added `group-off` to it, for a
      group with `blocking = false`. `applied` is a query the test ran for, whichever way
      it answered. The other two say why it did not run at all. The column arrives with a
      default, because this is the first one added to a table the first migration already
      shipped.
- [x] A carrier for the decision from the blocking test to the log row in `pipeline`. It is
      `Blocked` on the answer and `Outcome` into the row builder, and it is built only where a
      row will be written.
- [x] `dns_blocking_disabled`, a gauge that is 1 while the switch is off and 0 while it is on.
      It carries the `dns_` prefix that `02-atomic-list-compilation.md` settled on. The
      `tadoru_` this task first wrote is the older spelling from before that convention.
- [x] `manual/blocking.md` gains the modes, the lifetime, the TXT report, the bypass list and
      the disable timer. `manual/cli.md` gains the three commands.

## Testing

- **Every mode answers every type.** A, AAAA, MX and TXT against each of the four modes,
  which is the table above as a test.
- **`zero` answers the null address and NODATA.** `0.0.0.0` for A, `::` for AAAA, and NOERROR
  with no records for MX.
- **`address` with one family configured answers NODATA for the other**, rather than an A
  record for an AAAA question.
- **`nxdomain` answers NXDOMAIN for every type**, including TXT with the report off.
- **The answer carries no SOA**, in every mode, so nothing negative is cached by its minimum.
- **The AA bit is clear** and the RA bit follows the server's setting.
- **The lifetime is the setting, on the records that have one.** Ask for A, read the TTL, and
  assert it is 2 by default and the configured number after a change. A number past the bound
  is a refused revision. A NODATA and an NXDOMAIN carry no record and therefore no lifetime,
  which is what the absent SOA means.
- **The TXT report names the list and the rule and not the group.** Turning it off gives the
  mode's answer for other types.
- **A long rule is cut rather than dropped.** A rule near the length of a name produces a
  string of 255 octets at most, ending in `...`, and one TXT record rather than two strings.
- **A bypassed address is not blocked**, and its log row has no block columns. A bypassed
  subnet covers the addresses in it and not one outside it.
- **A disable expires on its own.** Disable for one second, assert the name is answered,
  wait, and assert it is blocked again with no further command and with no timer anywhere.
- **An untimed disable holds until an enable**, and a restart ends it.
- **A timed disable outside 1 to 86400 seconds is refused**, with the bound in the message.
  Both ends of the range are taken, and an untimed one is not refused.
- **A body the switch route cannot use is refused.** A misspelled field is named in the
  refusal, `seconds` with `disabled: false` is refused, and a refusal changes nothing.
- **The route writes the pointer the pipeline reads.** A read of that pointer after each of
  the three writes, because a route that answers correctly and stores nothing looks the same
  from outside.
- **The switch is read per request.** Disable while a query is in flight and assert no answer
  is half blocked and half not.
- **The log says why a query was not blocked.** A bypassed client's row reads `bypassed`, a
  query during a disable reads `disabled`, and a query nobody blocked reads `applied`.
- **With `store_names = false` a blocked row carries no name**, in `block_rule` or anywhere
  else, and it still carries the list.
- **A blocked answer truncates like any other.** A large TXT report over UDP with a 512 byte
  limit sets TC rather than sending a message nobody can read.
- **A `dig` against a running server**, which is what an operator does first:

```bash
# The default mode.
dig @127.0.0.1 ads.example.com A +short          # 0.0.0.0
dig @127.0.0.1 ads.example.com AAAA +short       # ::
dig @127.0.0.1 ads.example.com MX +noall +comment  # NOERROR, no answer records

# Why it was blocked.
dig @127.0.0.1 ads.example.com TXT +short
```

## References

- `01-blocklist-engine.md` - the test that produces the decision this answers.
- `02-atomic-list-compilation.md` - the record, the counter, and the ADR the operator routes
  need.
- `05-client-identity.md` - the client model `bypass` is the smallest form of.
- `06-client-groups.md` - the per-group mode and the group with no sources.
- `08-cname-cloaking.md` - the feature that fills `block_name`.
- `10-local-zone-lite.md` - where the AA bit belongs.
- `03-config-store-and-api/11-query-log.md` - the columns this fills.
- [RFC 2308](https://datatracker.ietf.org/doc/html/rfc2308) - NODATA and negative caching.
- [RFC 8020](https://datatracker.ietf.org/doc/html/rfc8020) - what NXDOMAIN says about the
  names under it.
