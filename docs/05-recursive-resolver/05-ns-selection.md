# Choosing a name server

Tracked in [#50](https://github.com/bitcldr/ariadne/issues/50).

## What

A zone has several name servers and they are not alike. One answers in 8
milliseconds and another in 300. One is on a network that drops our packets. One is
delegated for the zone and answers as though it never heard of it. This file decides which
one the walk asks, in what order, and how many at once.

It also owns the record of what the walk learned about each server: how fast each address
answers, which ones failed, and which ones are delegated for a zone they do not serve. The mark
for a server that rewrites the case, which feature 04 made, stays in a table of its own.

The rules come from [RFC 4697](https://datatracker.ietf.org/doc/html/rfc4697), which is a
list of the ways resolvers behave badly and what to do instead.

## Why

A walk of three zone cuts asks three servers. Picking the slowest of each set turns a
40 millisecond answer into 900, and the client is waiting for all of it.

Worse than slow is silent. A server that never answers costs a timeout, which is seconds
rather than milliseconds, and a resolver that keeps asking it pays that every time. The same
holds for a server that is delegated for a zone and answers without authority, which the
documents call lame. Both are common: a zone whose operator moved a server and left the
delegation behind is a zone with a dead entry in its NS set for years.

The last reason is the one RFC 4697 was written for. A resolver that handles these badly
becomes a burden on the servers it asks. It sends the same query to a dead address a thousand
times an hour. Or it asks a parent zone again and again about a child that is down. The
document's recommendations are as much about not being that resolver as about answering
quickly.

## Spec

Every rule below is from RFC 4697. It recommends rather than requires, except where this
file says otherwise.

### Choosing among the servers of a zone

Section 2.11.1 gives five rules for the choice.

Treat every NS record in the set equally, and ignore the order the records arrived in. A
server does not become better by being first in a reply.

Use the whole set rather than a subset fixed in the code. A resolver that asks two of a zone's seven servers
fails once those two are down.

Track how each server performs, and the document names response time as a good measure.
Prefer the one that performs best.

Penalise a server that does not answer with a very high response time. That is the
document's own wording, and it makes one mechanism cover both "slow" and "silent".

Do not lock onto one server. Measure all of them from time to time, or a server that
recovered is never noticed.

### A server that is lame

A lame server is one that is delegated for a zone and answers as though it is not
authoritative for it. Section 2.2.1 gives four rules.

A resolver records what it found, against the tuple of the zone name, the class and the
server's address. The zone name comes from the owner of the NS record.

A server known to be lame is not asked again for a configurable interval. The document
requires that of an implementation that records lameness at all. It recommends a minimum of
thirty minutes.

Where every server of a zone is lame, the resolver ignores the flag and asks anyway. Some
servers are lame for one record type and fine for another, which
[RFC 4074](https://datatracker.ietf.org/doc/html/rfc4074) describes. A zone that is
unreachable is worse than a wasted query.

Lameness is not inherited. A server lame for a parent zone can be perfectly
authoritative for a child of it. So the record is about the zone rather than about the server
alone.

### A zone that answers nothing

RFC 4697 section 2.1.1 said a resolver must not ask a zone's parent for the NS set of a child
whose servers are all failing.
[RFC 9520](https://datatracker.ietf.org/doc/html/rfc9520) section 3.3 replaces that rule with
a wider one, and this file follows the newer document.

A resolver that meets a zone whose name servers are all unresponsive must cache the
resolution failure. It must then limit queries to that zone's parent, and to every other
ancestor, as much as it limits queries to the zone itself. So the rule is no longer about the
NS type and no longer about one zone above.

The reason is the load it makes. A zone goes down, and every resolver that wants a name in it
starts asking the parent. The parent is one zone for millions of children, and this is how a
single outage becomes a flood above it.

Section 2 of that document says what a failure is. None of the servers gave a useful
response. Useful means one of three things: the data asked for, a referral to a zone below, or
an authoritative statement that the name or the type does not exist.

So NXDOMAIN with AA set is an answer rather than a failure, and so is an authoritative empty
NOERROR. Everything else is a failure: a timeout, REFUSED, SERVFAIL, FORMERR, NOTIMP, an empty
reply without authority, and a reply the rules of `01-iterative-resolution.md` refuse.

### The failure cache, and how many tries

RFC 9520 section 3.1 bounds the tries. One query goes to one server address over one
transport at most three times. After that the address counts as unresponsive for that query.
That is the bound `resolution.rs` already carries.

Section 3.2 requires a cache of resolution failures. An incoming query that matches a cached
failure produces no outgoing query at all. The lifetime is at least one second and never more
than five minutes. The minimum is a value an operator can raise. And the document recommends a
backoff that lengthens the lifetime while a failure persists.

It also asks for a measure against a flood of failures filling that cache, which is a bound on
its size.

### Name servers that take work to find

Section 2.3.1 says a resolver copes with a name server whose own name needs resolving,
however deep that goes. It also asks for a counter of effort, to stop a loop or too much work.
That is the budget and the cycle set of `01-iterative-resolution.md`, and this file adds
nothing to them.

### Sending too much

Two sections ask for the same thing. Section 2.4.1 is about fetching glue and section 2.5.1
is about replies that a firewall drops. Both recommend keeping the rate down, and both ask
for logic that notices queries going out with nothing coming back.

## Design

Crate `resolver`. This file owns the per-server record in the delegation store, the choice
between servers, and the throttle.

### What is remembered, and where

Three things, and each has its own home because each is about something different.

```rust
/// What the walk learned about one address, whatever zone it serves.
///
/// Keyed by address in a table of its own rather than held on a delegation. Speed
/// and reachability are properties of a machine, so they outlive the delegation
/// that introduced it. A delegation holds address record sets that expire, and
/// `01-iterative-resolution.md` replaces them whole, which would throw this away.
struct Reached {
    /// The smoothed round-trip time in microseconds, or `None` until the first
    /// sample. A timeout is a sample at the timeout, which is what makes a silent
    /// server the slowest one rather than an unmeasured one.
    latency: Option<u32>,
    /// Timeouts in a row, and when the last one was. A reply of any kind clears
    /// the count.
    quiet: (u16, Instant),
}

/// A server that answered for a zone as though it did not hold it.
///
/// RFC 4697 section 2.2.1 keys this by the zone, the class and the address. The
/// class is IN for every query this build sends, so the stored key is the pair
/// and the class is an invariant rather than a field.
struct Lame {
    zone: Name<'static>,
    address: IpAddr,
    until: Instant,
}
```

Both tables are bounded and beside the delegation store rather than inside it. The bound is
what stops a hostile namespace from filling memory with addresses nobody asks about twice.

### The choice

The arithmetic already exists. `UpstreamHealth` in this crate smooths a round-trip time with
a weighted average. It picks the fastest 90 times in a hundred and spreads the other ten over
the rest. A counter decides that share rather than a random draw, so a test can reason about
it.
The reasoning behind those numbers is in
`02-forwarder-and-cache/05-latency-based-selection.md`, and every word of it applies here. The
fastest is what a client wants. An average that gets no samples never moves, so the explore
share is what lets a recovery be noticed.

What does not carry over is the shape. `UpstreamHealth` is an array fixed at construction and
indexed by position, because the upstream list comes from the configuration. A zone's servers
arrive in a referral and expire, so the numbers live in the table above.

The counter that decides the 90 in a hundred lives on the delegation rather than beside the
table. One counter for the whole server lets one busy zone spend the explore turns of a quiet one.
The quiet zone's second server then waits a hundred of somebody else's queries for its first
sample. `UpstreamHealth` has one counter because it has one list. Review found
this.

The choice happens in two steps, and the order of the two is a rule of RFC 4697
section 2.11.1:

```rust
/// The addresses of this delegation, in the order to try them.
fn order(&self, delegation: &Delegation, zone: &Name<'_>) -> Vec<IpAddr>;
```

First a name server name is chosen, and every name in the NS set weighs the same. Then an
address of that name is chosen. Doing it the other way round gives a server with four
addresses four times the share of a server with one. That is the opposite of treating every NS
record equally. Review found that.

Inside one name, the addresses are ordered by what is known: one with no sample first, because
one query buys a measurement the next thousand queries use, then the faster one. Across names,
the fastest name is chosen 90 times in a hundred by the smoothed time of its best address.

A lame address is left out. Where every address of the delegation is lame, the whole set comes
back in the ordinary order, which section 2.2.1 asks for.

The five rules of section 2.11.1 are then properties of that function. The arrival order is
not read. Every name is in the list. The measure is the response time. A timeout is a sample
at the timeout, so a silent server sinks by the same arithmetic that sorts a slow one. And the
explore share means no name is locked out.

### How many at once

One. The walk asks one address, waits, and asks the next where that one fails.

Asking two at once halves the wait where one is slow. It also doubles the traffic every zone
receives from this server. RFC 4697 is a document about resolvers that send too much, so the
default is the quiet one.

There is one exception, and it is bounded by four rules.

The chosen address has a smoothed time, and where the wait passes three times it, the second
address in the order gets the same question. An address with no sample never hedges, because
there is no number to be three times.

There is one exception and another file owns it. `09-outbound-network.md` races the two families
of a server with no measurement, once, to learn which one answers. It is a hedge without a sample
by this file's rules, and it follows every other rule here: a permit before each send, the first
useful answer winning, and the loser measured.

The budget is a permit taken before each send rather than a count added afterwards. One
exchange can spend more than one transmission, because an EDNS retry or a fallback to TCP
happens inside it. Counting afterwards lets two exchanges pass a bound that neither one
broke. The permit comes from the `Walk` of `01-iterative-resolution.md`. The one task that owns it
takes both permits before either reply is awaited. So nothing shares a mutable
borrow across tasks: one task, two futures, and a select between them.

The first useful response wins and the other is dropped. Useful is the word RFC 9520 section 2
defines, so a SERVFAIL from the faster address does not beat an answer from the slower one.

The loser has one job left, which is to be measured. Its reply is read for the sample alone and never for
data. So a hedge is not a way to get an answer from the server that lost. The
future is dropped at the resolution's deadline, whichever way it went, and two queries in
flight is the whole bound: a hedge never hedges.

Three times its own average, rather than a fixed number of milliseconds. A server that answers
in 8 milliseconds and takes 24 is in trouble. One that answers in 200 and takes 250 is not. A
fixed threshold gets one of those two wrong.

### Recording a lame answer

Feature 01's reader already names why a reply was useless. A reply with no AA bit, no referral
further down and no denial is the lame case, and the reader's `Useless` says so.

The walk turns that into an entry in the table, with the zone from the delegation it was
asking about and the address it asked. The entry lasts thirty minutes, which is the minimum
the document recommends, and the interval is a setting so an operator can raise it.

Where the table holds every address of a delegation, the order function returns the whole set
and the walk asks anyway. A counter says how often that happened, because a zone in that state
is a zone somebody has to fix.

### A zone that answers nothing, and the two reasons to ask an ancestor

RFC 9520 section 3.3 is the one requirement, and it is easy to break by accident. Two other
files send the walk upwards, and only one of them is allowed.

`01-iterative-resolution.md` sends it up where the delegation's addresses expired. That is
allowed: the data is old, the parent has fresh data, and nothing about the child is failing.

What is refused is going up because the child's servers are down. The suppression cannot live
on the delegation either. A delegation disappears exactly as it expires, and that is the moment
the walk wants to go up. Review found that.

So it lives in the failure cache instead, which is where RFC 9520 puts it. That cache holds
two kinds of entry, and keeping them apart is the difference between a rule and an outage.

An entry for one query is about a name, a type and a class. It stops that query and nothing
else.

An entry for a zone is about a zone whose every address is unresponsive. While it lasts, no
query about a name inside that zone goes to the zone, to its parent, or to any ancestor. It
does not touch a name outside that zone. A failed resolution of `example.com` must leave
`other.com` alone, and review found the first version of this file suppressing the whole of
`com`.

Each entry has its own lifetime: at least a second, never more than five minutes, and longer
each time the failure repeats, which is the backoff section 3.2 recommends.

The name is answered SERVFAIL while the entry lasts, and the entry is what stops the flood
above.

### Why the timeouts are counted at all

The failure cache stops the queries. The count in `Reached` does something else. It sinks an
address in the order, so a zone with one dead server and three live ones stops paying a timeout
on most queries.

It counts timeouts rather than failure codes. A SERVFAIL is a response, and RFC 9520 section 2
makes it part of a resolution failure, which the cache above handles. A timeout is the absence
of a response, which is what sections 2.4.1 and 2.5.1 of RFC 4697 ask a resolver to notice.

The count that matters is three resolutions in a row where every transmission to that address
timed out. Three, because one resolution sends at most three queries to one address, which is the bound
of RFC 9520 section 3.1. So this is up to nine packets with nothing back. The address is then skipped for a minute rather than
moved down the order. Moving it down still asks it on the explore turns, which is traffic at a
machine that answers nothing.

One probe ends the cooldown. At the end of the minute the address is tried once, and a reply
clears everything while another timeout starts a new minute. Where every address of a delegation is in a cooldown,
one of them is probed rather than all. That is the only query the zone receives until something
answers.

### What an operator sees

Three counters under the `dns_` prefix: lame answers, throttled addresses, and hedged queries.
Two more values in `server.toml`:

```toml
# server.toml
# lame_interval_minutes = 30   # how long a lame server is left alone
# hedge = true                 # ask a second server where the first is slow
```

The interval has a floor of the thirty minutes the document recommends, so a value below it is
refused rather than quietly raised. `manual/configuration.md` gains both rows, and
`manual/troubleshooting.md` gains the lame answer, because an operator who owns the zone is
the person who can fix it.

### What was built

The table is `ServerHealth` in `selection.rs`, and `Iteration` holds it. The marks of
`04-case-randomization.md` stayed in `CaseMarks`, because the client reads them in both modes.
The server shares one `CaseMarks` between the two modes and keeps it across a reload. It keeps the smoothed
time of each address, by the arithmetic of `UpstreamHealth`: the same `blend`, and the same 90
in a hundred. It holds 16384 addresses at most. A full table drops every address with no sample
for an hour, and where none is that old, the older half. Review found the first version taking
the first eight entries of the map, which are the same eight each time. One lock covers the
table. The walk takes it twice for each server it asks,
and each hold is a few map operations beside a round trip. A reload carries the table, because
the speed of a machine does not change with a setting.

The counter that decides the explore turns is on the store's entry for the zone, through
`Delegations::turn`. The walk reads a `Delegation` as a copy, so a counter on the copy counts
nothing. The zones the store does not hold share one counter. Review found the first version
giving them turn zero every time, which pinned such a zone to its fastest server.

`order` answers the servers rather than the addresses. Each server comes with its addresses in
order, because the walk resolves a server with no address by its name. Such a server goes last,
because asking it costs a lookup first. The design did not say where it goes. It also takes part
in the explore turns once every server with an address has a sample. So a zone whose servers
inside it answer still measures the ones outside it. Each such turn costs a walk of its own. So a
lookup that finds nothing keeps the name out of the explore turns for thirty minutes. A lookup
that finds an address ends the mark, and a lookup skipped for a cycle makes none. On an explore
turn the lookup gets one timeout, the price of exploring a slow server. The servers after it
keep the rest of the deadline. Each block of a hundred turns starts its ten explore turns where
the last block stopped. So a zone with more than ten slower servers still reaches every one.
Review found all four gaps. The name still comes last in the order, because it is then the only way in.

A name with no sample leads across names too, and the turn rotates among such names. The design
said that only inside a name. Without it, the first name to be measured leads every turn but the
explore ones, and the other names wait for their first sample. The names are sorted before the
choice, so the arrival order of the NS set is not read even between equals.

The walk records a sample after each exchange of `ask`. A useful reply, in the sense of RFC
9520 section 2, is the time it took. Everything else that came back is a sample at the timeout,
because it is worth what silence is worth. That covers SERVFAIL, REFUSED, a lame reply, a reply
that did not parse, and a reply in another case. A wait that ran to the timeout is one too, and
so is a socket error such as a refused connection. A wait the deadline cut short records nothing.

Review found two holes in the first version. It timed a SERVFAIL like an answer, so a server
that fails at once was the fastest and led nine turns in ten. It also skipped a reply in another
case, so a server that rewrites the case stayed unmeasured and led every choice.

Priming records nothing yet, and neither does the exchange after a case mismatch. The root's
servers get their samples from the walk, which asks the root like any other zone.

A dead server of a zone with a live one leads the ten explore turns in a hundred, and each costs
a timeout. That is the explore share working as designed, and the rest below is what stops it.

The rest counts silent exchanges rather than resolutions. The walk asks one address one question
once per resolution, so the two are the same count for one question. A silent exchange is a wait
that ran to the timeout, with no reply before it. The third one in a row makes the address down,
rests it for a minute, and `dns_throttled_addresses_total` counts it.

A reply of any kind clears the count, a useless one included, because the machine is up. So a
lame server or one that answers SERVFAIL is never down. The slow sample sinks it, and the lame
table skips it. A timeout after a truncated datagram or a refused OPT record follows a reply, so
it is not silence either. A socket error, such as a refused connection, sinks the address and
never counts toward a rest. It can be this machine's own, or a forged ICMP message. Review found
the first version counting both as silence.

A down address is left out of the order, whether its rest ended or not. At the end of its minute
it is due a probe. `order` puts the probe first, one per call, the address whose rest ended
first, and claims it for another minute. So concurrent resolutions do not all send it, and a
recovered server is noticed within a minute even beside a live one. A reply ends the claim, and
a silence renews it. Where every address rested, review found the first version asking one at once.
It also left a recovered one to wait for an explore turn.

Where every address is down and none is due, the zone gets no query at all. The lame servers are
up, so they are asked in that case, and a lookup that finds a down address drops it. An address
rests on its own, so a server with an IPv4 and an IPv6 address costs up to three timeouts on
each. The two are separate paths, and one can be down while the other answers. Priming does not
use the table. It has its own cooldown, and its hints are the root servers of 12 operators.

The failure cache has its two kinds of entry. The entry for a query is the answer cache's, which
phase 02 built: a failure the network caused is cached as SERVFAIL for `failure_ttl`. The entry
for a zone is the mark on the store's entry for it, which `Delegations::fail` makes and
`failing` reads. The mark stays after the zone's delegation dies, which is what section 3.3
needs.

`Delegations::failing_zone` reads every zone that holds the name, from the name up to the
closest zone the store knows. The walk fails a name at once where one of them is failing, before
it sends anything. So a name in a failed zone whose delegation died never reaches the parent,
and a sibling of the failed zone is not touched. A failure above the closest zone is not read,
because the walk never asks above it. Review found the first version reading the closest zone
alone, so a dead delegation sent the walk back to the parent.

`ask` reads the same zones again before it sends, for the name it asks. So a zone that another
resolution marked in the meantime is not asked either. The walk reads a failed root before it
primes, because priming asks the root's servers. Eviction counts a dead entry with a live mark
as live, because the mark keeps the walk from the parent. Two NS sets
with the same servers in another order are the same set, so a reordered referral keeps the
mark. Review found all four gaps.

A zone mark lasts `failure_ttl` the first time and twice as long on each repeat, never past five
minutes. Where two resolutions fail the zone at once, the later end wins, so the mark is never
shortened. A useful reply from the zone starts the count again, and so does a new NS set. The
store's own bound holds the marks, because each one is part of an entry. The entry for a query
has no backoff yet, so RFC 9520 stays `partial` in the index.

The hedge is `Iteration::race`, and it runs on the first exchange that `ask` sends to a zone.
The lead address must have a sample, and the walk must have room for two exchanges, which
`Walk::permits` checks before the first send. The second address is the next one in the order.
Where the lead takes three times its average, the second goes out, and
`dns_hedged_queries_total` counts it. Both futures run in the one task that owns the walk, under
one `select!`, so nothing shares a mutable borrow.

The first useful reply wins, by the reader's own rules without the side effects of `judge`.
Where neither is useful, the lead's reply is the one read. The winner goes through the rest of
`ask` as any reply does, so its samples, lame marks and refusals are the ordinary ones.

The loser is not waited for, which differs from the design. The walk returns with the winner,
and a future that outlived the call has nothing to report to. So a loser that already replied is
measured by its reply, and one still waiting is dropped. A dropped loser is charged the queries
it sent, which `client::Sends` counts before each one leaves. It can have sent a datagram and a
stream that no `Exchange` reports. The first version charged four, the most one exchange sends.
On a network where IPv6 answers nothing, each unmeasured server then cost five queries rather
than two. A cold `www.msn.com` with validation on reached the bound of 64 that way. A lead dropped
that way gets the time it waited as a sample, because its reply is at least that late. A second
address dropped that way gets no sample, because it was only just asked, and a short wait makes
it look fast.

The loop meets the loser's address later in the order and books it there rather than asking it
again. A loser that replied counts against the refused-reply bound and says the zone is not
silent. One that replied in another case is the server to escalate. A loser that stayed
silent is a server asked, so a zone where both halves stay silent is marked as failing. Where the
loser found the socket budget full and the lead said nothing useful, the walk ends with that
limit rather than the zone's failure. The budget is asked for two exchanges again at the send,
because a lookup before it can spend the room. The second address is never the lead's own.
Review found each of these.

So RFC 4697 is `partial` in the index. The choice of section 2.11.1 and the lame table of section
2.2.1 landed. The throttle that sections 2.4.1 and 2.5.1 ask for did not.

## Tasks

- [x] The health table: keyed by address, bounded, holding the smoothed time and the timeouts
      in a row with their timestamp. The two fields `04-case-randomization.md` needs stay in
      `CaseMarks`, a table of their own. The client reads them in both modes, and only the walk
      keeps this table. So the server builds one `CaseMarks`, shares it between the forwarding
      client and the walk's, and keeps it across a reload.
- [x] The field `08-ecs.md` adds to the health table: whether that address answered a query with
      an EDNS Client Subnet option, with its own expiry of a day. It is a map of its own beside
      the samples, because an address can have a record of the option before it has a sample.
- [x] The smoothing and the weighted choice taken from `UpstreamHealth`, with the same
      constants and the reasoning cited rather than repeated. The counter that decides the share
      lives on the delegation, so one busy zone cannot spend a quiet zone's explore turns.
- [x] `order`, choosing a name server name first and an address of it second, so a name with
      four addresses does not outweigh a name with one.
- [x] A name with no address known taking part in the explore turns. A lookup of it that finds
      nothing keeps it out of them for thirty minutes, because each such turn is a walk of its
      own. Found by review.
- [x] An address with no sample first inside its own name, and the fastest name 90 times in a
      hundred across names.
- [x] A timeout recorded as a sample at the timeout, so a silent address sinks by the same
      arithmetic as a slow one.
- [x] The `Lame` table: bounded, keyed by the zone and the address, thirty minutes by default,
      and never inherited by a child zone. The class is IN by construction rather than a field.
- [x] A lame answer recognised from the reader's `Useless` reason and written to that table.
- [x] Every address lame meaning the whole set is tried anyway, with a counter.
- [x] Two kinds of failure cache entry. One for a query, which stops that query. One for a
      zone whose every address is unresponsive. It stops a query about a name inside that zone
      from reaching the zone or any ancestor, and it touches no name outside it. That is
      RFC 9520 section 3.3.
- [x] That entry's lifetime: at least a second, at most five minutes, longer on each repeat,
      with the minimum a value an operator can raise, and the table bounded.
- [x] Three resolutions of nothing but timeouts putting an address in a cooldown for a minute,
      skipped rather than sunk, with one probe at the end of it and a reply clearing everything.
      Where every address of a delegation is in a cooldown, one is probed rather than all.
- [x] The hedge: a second address asked where the wait passes three times the first address's
      own average, and never without a sample. A permit is taken from the `Walk` before each
      send, both by the one task that owns it. The first useful reply wins, the loser is read for
      its sample alone, and its future is dropped at the resolution's deadline.
- [x] `lame_interval_minutes` and `hedge` in `server.toml`, with a floor of thirty on the
      first, and rows in `manual/configuration.md`. `lame_interval_minutes` has a ceiling of a
      day.
- [x] The three counters, and the lame answer in `manual/troubleshooting.md`. A fourth counts
      the zones whose every server was lame.
- [x] `docs/00-project/03-rfc-index.md`: rows for RFC 4697 and RFC 4074. Both landed with this
      file, and the task stayed unticked. Found by review.
- [x] `docs/00-project/03-rfc-index.md`: RFC 9520 credited for the part this file delivers. Its
      row names phases 02 and 05 and stays `partial`, because the entry for a query has no
      backoff yet.

## Testing

**The choice, as a unit test over one delegation.**

- **A name with four addresses does not outweigh a name with one.** Over two hundred choices
  between two such names, each name takes about half.
- **An unmeasured address is asked first inside its name.** Two addresses of one name, one
  without a sample, and it is the first of the pair in the order.
- **The fastest name is asked 90 times in a hundred**, and the other ten are spread over the
  rest. That is the assertion `UpstreamHealth` already carries, over the new shape.
- **Two zones do not share the share.** A hundred queries against one zone leave the other
  zone's explore turns intact. A single counter spends them.
- **A timeout sinks an address.** One timeout moves an address from the head of the order to
  the tail, because the sample is the timeout value.
- **A silent address is still first sometimes.** Over a hundred choices it leads the order about
  ten times, which is the explore share. Asserting only that it appears proves nothing, because
  every address appears.
- **The arrival order is not read.** The same set in two orders gives the same choice.

**The lame table.**

- **A lame answer is recorded against the zone and the address**, and the next resolution for
  that zone does not ask it.
- **The same address is asked for a child zone**, because lameness is not inherited.
- **Every address lame means every address is asked**, and the counter says so.
- **The entry expires**, and the address returns to the order.
- **A value below thirty minutes is refused** by the configuration reader.

**The timeouts and the failure cache.**

- **Three resolutions of timeouts put an address in a cooldown**, and the fourth resolution
  does not ask it at all. A reply inside those three resets the count.
- **One probe ends the cooldown.** After a minute the address is asked once. A reply restores
  it, and a timeout starts another minute.
- **Every address in a cooldown costs one probe**, not one per address.
- **A zone whose every address is unresponsive gets a failure entry**, and while it lasts no
  query about a name in that zone goes to the zone or to any ancestor. The fixture counts what
  the parent and the root receive, and both are zero.
- **A sibling zone is untouched.** With `example.com` suppressed, a query for `other.com`
  resolves, and the queries to `com` prove the suppression is not about the parent.
- **The entry lengthens on a repeat**, and never passes five minutes.
- **A minimum below one second is refused**, which is the floor RFC 9520 section 3.2 sets.
- **A delegation whose addresses expired is refreshed from its parent**, which is the case that
  is allowed, and the count is one.

**The hedge.**

- **A slow first address costs a second query.** The first address takes four times its average,
  the second answers, and the resolution finishes with two queries spent.
- **An address with no sample never hedges**, because there is no average to be three times.
- **A first address inside its average costs one query**, which is the ordinary path.
- **The hedge asks the budget.** A resolution with one query left in its budget sends the first
  and not the second, because each permit is taken before its own send.
- **The loser's data is never used.** The slow address answers with different records, and none
  of them reaches the client or the cache.
- **A SERVFAIL from the faster address does not win.** The slower address answers, and that
  answer is what the client gets.
- **The loser is measured.** After a hedge, the slow address has a sample, so it is not chosen
  as an unmeasured one next time.
- **`hedge = false` sends one**, which is one test that the setting is read.

## References

- [RFC 4697](https://datatracker.ietf.org/doc/html/rfc4697) - the choice in section 2.11.1,
  lameness in 2.2.1, indirection in 2.3.1, and the rate in 2.4.1 and 2.5.1. Its section 2.1.1
  is superseded.
- [RFC 9520](https://datatracker.ietf.org/doc/html/rfc9520) - what a resolution failure is in
  section 2, the three tries in 3.1, the failure cache in 3.2, and the ancestor rule in 3.3,
  which replaces RFC 4697 section 2.1.1.
- [RFC 4074](https://datatracker.ietf.org/doc/html/rfc4074) - servers that are lame for one
  type and not another, which is why an all-lame zone is asked anyway.
- `01-iterative-resolution.md` - the walk, the budget, the reader's `Useless` reason, and the
  delegation store this file writes into.
- `02-root-priming.md` - the root's delegation, which outlives every other one.
- `04-case-randomization.md` - the mark for a server that rewrites the case, which stayed in a
  table of its own.
- `02-forwarder-and-cache/05-latency-based-selection.md` - the smoothing and the 90 in a
  hundred, with the reasoning this file reuses rather than repeats.
