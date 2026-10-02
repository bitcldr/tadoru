# The outbound network

Tracked in [#54](https://github.com/bitcldr/ariadne/issues/54).

## What

Three questions about the queries this server sends, and none of them is about DNS.

Which address to send from, on a machine with several. Which family to use to reach a name
server that has an address of each. And how many resolutions to run at once before this server
says it is full.

The first two have a value an operator writes, and the third has a cap. All three are small, and this file exists
because the earlier files kept pointing at it: `04-case-randomization.md` left several source
addresses here, and `01-iterative-resolution.md` left the choice of family and put an interim rule
in place until this file replaced it.

## Why

A machine with two addresses sends from whichever one the kernel picks, and the kernel picks by
the route to the destination. That is right almost always. Where it is wrong the failure is
total and quiet: the query goes out from an address the far end cannot answer, or from one a
filter drops, and every name fails with a timeout.

An operator who has that problem needs a way to say which address. Nothing else fixes it,
because the choice happens inside the kernel before this server sees a packet.

The family matters for a different reason. A network with a default route for IPv6 and no actual
IPv6 connectivity is common, and it is worse than no IPv6 at all: every name server with an AAAA
record costs a timeout before the walk tries its A record. The health table of
`05-ns-selection.md` learns that and sinks those addresses, and until it has, the resolver is
slow for everybody. A switch that turns the family off is the fix an operator reaches for.

The cap is about the machine. A walk holds a socket, a task and a share of the budget. Ten
thousand at once is a machine out of file descriptors. The answer to a client past the cap has to
be a refusal rather than a queue nobody bounded.

## Spec

Little of this is in a document. What is there:

### Several addresses, used unpredictably

[RFC 5452](https://datatracker.ietf.org/doc/html/rfc5452) section 9.2 recommends that a resolver
with several addresses use them unpredictably for outgoing queries. The reason is the same as the
reason for a random port: every value an attacker has to guess is a value they can get wrong.

### Which address the system would pick

[RFC 6724](https://datatracker.ietf.org/doc/html/rfc6724) defines how a host picks a source
address and a destination address by default. It is the kernel's rule, and it reads the routing
table, the scope of each address and a list of precedences.

A server that binds a source address of its own overrides all of that for the socket it bound.
So the setting is a way to say "not the kernel's answer", and an operator who uses it takes
responsibility for the routing.

### How many tries per server

[RFC 9520](https://datatracker.ietf.org/doc/html/rfc9520) section 3.1 bounds the queries one
resolution sends to one address over one transport at three, which `resolution.rs` already
carries. Nothing in this file changes it. The cap below is about how many resolutions exist at once
rather than how many queries one of them sends.

## Design

### Source addresses

```toml
# node.toml
# outbound_addresses = ["192.0.2.10", "2001:db8:1234::10"]
```

Empty by default, which means the kernel chooses by the rules of RFC 6724. That is the right
answer on a machine with one address of each family, which is most machines.

A non-empty list means every outbound socket binds one of these before it sends. The one is chosen at random for each query, from the
entries of the same family as the destination. Random is what RFC 5452 section 9.2
recommends. A list with no address of the destination's family leaves
that family to the kernel rather than failing. An operator who names one IPv4 address has said
nothing about IPv6.

In `node.toml`, because an address on this machine is the most node-local thing there is. Each entry is one address rather than a prefix, so it is
read as an `IpAddr` and not as an `IpNet`. The list holds 64 at most.

An address the machine does not hold is refused where a generation becomes active, which is
before any query reads it. A socket that cannot bind fails every query. A reader that accepts such an address moves a total
outage from a file somebody is editing to a server somebody is running.

An address can also go away while the server runs, because an interface went down. A bind that
fails at send time then falls back to the kernel's choice and writes one line, rather than failing
the query. A server that answers from the wrong address beats one that answers nothing. The line is what
tells an operator which of the two they have.

Both transports bind. A query over TCP binds an address of the list by the
same rule a datagram follows. That covers both reasons to use it: a truncated reply, and the rule of
`04-case-randomization.md`.

### The family

```toml
# server.toml
# ipv6 = "enabled"     # the default: use whichever answers
# ipv6 = "disabled"    # never use an IPv6 address of a name server
# ipv6 = "preferred"   # try IPv6 first for a server with no measurement
```

`enabled` is the default and it needs almost no code, because `05-ns-selection.md` already does
the work. An address is one family, the health table measures each address, and the order it
produces puts the faster one first. A network where IPv6 works ends up using it, and a network
where it does not ends up not using it, without a setting.

What the table cannot do is the first query to a server with no measurement. There the order has
no sample to read, and one of the two families gets tried first. `enabled` asks both and takes
whichever answers first.

That race is a hedge, so it follows the four rules `05-ns-selection.md` already gives one. A
permit is taken from the walk's budget before each send, and every send counts: an EDNS retry and
a fallback to TCP happen inside an exchange, so two exchanges can spend more than two. The first
useful answer wins, by the definition RFC 9520 section 2 gives. The loser is measured rather than
thrown away. And both are dropped at the resolution's deadline.

That file forbids a hedge without a sample, which is exactly this case. So it names this one as
the exception, rather than leaving two rules to contradict each other.

Two shapes need saying. A server with one family alone races nothing: there is one address, and
it is the only thing to ask. A server measured in one family and not the other asks
the measured one first, because a number beats no number. The unmeasured address gets its sample
from the explore share of that same file.

`disabled` drops every IPv6 address of a name server from the order. It is for the network with a default route and no
connectivity. There every AAAA costs a timeout, and the health table learns about it once per
address. It is a switch an operator throws while they fix their network, and
the manual says that rather than presenting it as a tuning knob.

`preferred` sends the first query of an unmeasured server over IPv6 alone. It is for an operator
who wants the traffic on IPv6 and accepts a slower first contact where a server's IPv6 is broken.

The setting is in `server.toml` rather than `node.toml`, because it is about how this server
resolves rather than about the addresses of one machine. A cluster resolves the same way on every
node.

### How many resolutions at once

```toml
# server.toml
# max_concurrent_resolutions = 256
```

One global number, and 256 by default. The reason for that value is the socket budget, and the
first draft of this file got the arithmetic wrong.

One client holds at most 1024 sockets, and that budget covers the forwarding path as well as the
walk. A resolution holds one socket at a time and two while it hedges. So 512 resolutions can ask
for the whole budget and leave the forwarding path nothing, which review found. 256 resolutions
reach 512 sockets at their worst and leave half the budget for everything else.

A query past the cap is answered SERVFAIL. Not dropped, because this is the server's own
condition rather than an attacker's traffic. The client learns to ask again rather than waiting out
its own timeout. And not queued, because a queue here is memory an attacker chooses the size of.
That is the reasoning `02-forwarder-and-cache/04-request-coalescing.md` already carries for its own
limit.

Three permits guard one resolution: this cap, the per-client cap of `07-rate-limiting.md`, and the
single-flight slot. All three are taken together, under the lock that slot already holds. Otherwise a query that
failed one of them still creates the slot and collects waiters.

The count lives outside the policy snapshot. A reload replaces the snapshot. A counter inside it
forgets every resolution in flight, and the cap is then passed by as many as were running.

That refusal is a capacity failure, and `07-rate-limiting.md` says such a failure is not cached:
it says nothing about the name.

The cap counts resolutions rather than queries. A client asking a thousand cached names spends
none of it, and fifty clients waiting on one single-flight leader spend one.

### What this replaces

`01-iterative-resolution.md` holds the interim rule: walk the list in the order given, ask for
both families, and take whichever answers. That rule is now the `enabled` mode, written down once
here, and that file points at this one.

`05-ns-selection.md` forbids a hedge without a sample. This file's race is that case, so the
exception is named in both places rather than left as two rules that disagree.

`04-case-randomization.md` listed several source addresses as belonging here. They are the setting
above.

### What an operator sees

One counter for queries refused for capacity, and one gauge for resolutions in flight, both under
the `dns_` prefix. A gauge rather than a counter for the second. The question an operator asks is how close the
server is to the cap right now.

`manual/configuration.md` gains the three rows. `manual/troubleshooting.md` gains two cases. Every name
failing on a multi-homed machine, which is the source address. And every name slow on a network
with broken IPv6, which is the family.

### What was built

The three are `outbound_addresses` in `node.toml`, and `ipv6` and
`max_concurrent_resolutions` in `server.toml`.

The source addresses live in `UpstreamClient::with_sources`. `pick_source` chooses one address of
the destination's family at random, and the unspecified address where the list has none. Both
`bind_ephemeral` and `connect` bind it, with the port rules of `04-case-randomization.md` on top.
A bind that fails with `AddrNotAvailable` goes to the kernel's choice and writes one warning. That
fallback spends none of the eight port tries. Any other bind error still fails the query, because
it says nothing about a missing address. The stream after a truncated datagram picks its own
address from the list. Review asked for the datagram's address, but any address of the list is one
the operator allows, and passing one through the exchange buys nothing.

The check that the machine holds each address is a trial bind in `node_refusals`. The preflight
calls it where a generation becomes active, and the command line calls it where it activates a
revision with the server stopped. The reader of the files cannot answer that question, because the
answer is about the machine at one moment rather than about the file. So the reader checks the form of each entry alone. It refuses a prefix, the unspecified address, an IPv4 address
written as an IPv6 one, and an address named twice.

The family is `Family` in `selection.rs`. `order_in` drops every IPv6 address for `Disabled`, and
a server whose addresses were all IPv6 leaves the order with them. A server outside the zone whose glue was IPv6 alone stays in the order with no address, so the
walk looks up its IPv4 address. For `Preferred` it puts an unmeasured IPv6 address before
IPv4. Within one server, a family with a sample goes before a family
with none, in every mode. The unmeasured family is then asked where the measured one fails or is
slow enough to hedge. The first version sorted every unmeasured address first, which review found.
The priming query follows the mode as well, for a cold start and for a refresh. Its two families
take turns, IPv4 first and IPv6 first for `Preferred`, and each keeps its random order. A live
run on a network with no IPv6 found the random order trying two IPv6 roots in a row. Two
timeouts of 2 seconds spend the resolution deadline of 3, so about one priming in four failed.
Taking turns means that no two tries in a row go to one family. A broken family still costs a
timeout each time its turn comes, so a fast refusal from an IPv4 root lets several IPv6 timeouts
through.

The race of `enabled` is a branch of `hedge_for`. It applies where the lead address of the first server
has no sample. Where that server also has an unmeasured address of the other family, both go out at once.
The four rules of a hedge hold, because the race is a `Hedge` with no delay. Four things differ
from the plan:

- The race lives inside the hedge, so `hedge = false` turns it off as well. Then `enabled` asks
  the addresses in the order `05-ns-selection.md` gives.
- The loser of a race is given three times the winner's time, and 10 milliseconds at least,
  before it is dropped. Its sample is then the time it waited, which is a lower bound. Without
  the wait the loser was dropped before it sent, and it never got a sample. A dropped loser is
  charged the queries it sent, which is one for a silent address (`05-ns-selection.md`).
- The lookup of a name server's own address does not race. In `enabled` it asks for A records
  first and then AAAA records where there are none, which is the interim rule of
  `01-iterative-resolution.md`. In `disabled` it asks A alone. In `preferred` it asks AAAA and
  then A, and keeps both, because a server found by AAAA alone has nothing to fall back to. The race is for the query to
  the server. A lookup that raced doubles the queries of every missing glue record.
- `max_concurrent_resolutions` counts forwarded resolutions as well as walks. The socket budget
  it comes from is shared by both paths, so a cap on one of them leaves the other unbounded.

The cap is `rate::Capacity`, which the pipeline holds outside the policy snapshot. A resolution
takes a `Running` guard inside the single-flight closure, before the per-client permit. So a
refused query creates no slot, and a waiter or a cached answer never takes a place. The guard
gives the place back on drop, which covers a cancelled client as well. A refusal answers SERVFAIL
and counts `dns_capacity_refused_total`, and `dns_resolutions_in_flight` is the gauge. The refresh
of the root's servers runs outside the cap. It is one task at most, because it is a single-flight,
and the cap lives in `pipeline`, which `resolver` does not depend on.

RFC 6724 stays the kernel's rule, which is why the index marks it partial. This server replaces
its source choice only where `outbound_addresses` names an address of the family. The order of
`05-ns-selection.md` replaces its destination order, because the health table measures each
address rather than reading a table of precedences.

Two tests prove less than the plan asked. The distribution test calls `pick_source` two hundred
times rather than sending two hundred queries. A test cannot count on a machine with two local
addresses of one family. The fallback test proves that the query goes out, but not that the line
was written. `resolver` has no way to read its own log in a test. On
Linux the loopback tests bind 127.0.0.2, which the kernel never picks by itself. On a machine
that holds 127.0.0.1 alone they bind that, and then they prove less.

## Tasks

- [x] `outbound_addresses` in `node.toml`, empty by default, at most 64 entries, each read as an
      `IpAddr` rather than as the `IpNet` of `allow_recursion`, and refused at activation for
      an address the machine does not hold.
- [x] A socket binding one of those addresses, chosen at random per query from the entries of the
      destination's family, which is what RFC 5452 section 9.2 recommends.
- [x] A destination family with no address in the list left to the kernel rather than failing.
- [x] A bind that fails at send time falling back to the kernel's choice, with one line.
- [x] `ipv6` in `server.toml` with `enabled`, `disabled` and `preferred`, and its row in
      `manual/configuration.md`.
- [x] `enabled` asking both families of an unmeasured server and taking whichever answers first,
      which replaces the interim rule of `01-iterative-resolution.md`.
- [x] `disabled` dropping every IPv6 address from the order that file produces.
- [x] `preferred` sending the first query of an unmeasured server over IPv6 alone.
- [x] `max_concurrent_resolutions` in `server.toml`, 256 by default, with a row in
      `manual/configuration.md` naming the socket budget it comes from.
- [x] A query past the cap answered SERVFAIL rather than dropped or queued, and that failure not
      cached, which is the rule `07-rate-limiting.md` states.
- [x] The counter and the gauge.
- [x] `manual/troubleshooting.md` gains the multi-homed failure and the broken IPv6 slowness. It
      also gains the SERVFAIL past the cap, which is a new refusal.
- [x] `docs/00-project/03-rfc-index.md`: a row for RFC 6724, and RFC 5452 credited for the part
      this file delivers.

## Testing

**The source addresses.**

- **A named address is used.** The fixture reads the source address of what arrived, and it is the
  one the list names.
- **Both families are bound.** A list with one address of each reaches an IPv4 server from the
  first and an IPv6 server from the second.
- **A family with no entry falls back to the kernel.** A list of one IPv4 address still reaches an
  IPv6 name server, and the source is a local address of that family.
- **TCP binds too.** A truncated reply sends the query again over TCP, and the connection's source
  address is the one the list names.
- **Every named address of a family is used.** Two addresses over two hundred queries, and each one
  carries between a third and two thirds of them. That is a distribution rather than proof of
  randomness, and it is enough to catch a picker that always returns the first.
- **An address the machine does not hold is refused where the generation activates**, with the
  address in the message.
- **A bind that fails at send time falls back.** The test removes the address from the list of what
  the machine holds, and the query still goes out with one line written.

**The family.**

- **`enabled` asks both families of a new server** and uses whichever answered on the next query,
  which the health table then keeps.
- **Both sends are charged.** A resolution with one send left in its budget sends one of the two
  rather than both.
- **The loser is measured.** After the race, the slower address has a sample, so it is not chosen
  as unmeasured next time.
- **A server with one family races nothing**, and the query count says one.
- **A server measured in one family asks that one first**, because a number beats no number.
- **`disabled` never sends to an IPv6 address**, although the fixture offers one and it is faster.
- **`disabled` with a server that has only an IPv6 address leaves that server unusable**, and the
  walk uses another server of the zone.
- **`preferred` sends the first query over IPv6**, and falls back to IPv4 where that fails.
- **A measured server is not re-decided by the setting.** With `enabled`, an IPv4 address that is
  faster keeps being chosen, which is the order of `05-ns-selection.md` rather than this file.

**The cap.**

- **The cap is reached and the next query is SERVFAIL**, with the counter moving.
- **The cap is exact.** The 256th resolution runs and the 257th does not.
- **A cached answer is served past the cap**, because it starts no resolution.
- **A waiter is served past the cap**, because it starts none either.
- **A refused query creates no single-flight slot**, so no waiter parks behind it.
- **A second name resolves once a resolution finishes.** The same name inside one second is held by
  the suppression of `07-rate-limiting.md`, so this test uses another name to prove the cap
  released.
- **The gauge goes up and down.** It reads the number running while they run, not only zero at the
  end, because a gauge that never increments also ends at zero.
- **A cancelled resolution releases its permit.** A client that goes away mid-walk leaves the gauge
  where it was before, which is the leak this test exists for.

## References

- [RFC 5452](https://datatracker.ietf.org/doc/html/rfc5452) section 9.2 - several addresses used
  unpredictably.
- [RFC 6724](https://datatracker.ietf.org/doc/html/rfc6724) - the source and destination selection
  a bound socket overrides.
- [RFC 9520](https://datatracker.ietf.org/doc/html/rfc9520) section 3.1 - the three tries per
  address, which this file does not change.
- `05-ns-selection.md` - the order of a zone's addresses, and the no-hedge-without-a-sample rule
  this file is the exception to.
- `01-iterative-resolution.md` - the interim family rule this file replaces.
- `04-case-randomization.md` - the other half of RFC 5452, and where several addresses were left
  for this file.
- `07-rate-limiting.md` - the per-client limits, which are about one client rather than about the
  whole machine.
- `02-forwarder-and-cache/04-request-coalescing.md` - the reasoning for a refusal rather than a
  queue, and the socket budget this cap sits under.
