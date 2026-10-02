# Who gets recursion

Tracked in [#51](https://github.com/bitcldr/ariadne/issues/51).

## What

This server does work for a client only where an operator allowed that client to ask. The list
of who is allowed is `allow_recursion` in `node.toml`. A query from anywhere else is answered
REFUSED with the RA bit clear.

Most of this landed in phase 04, before any of it was recursive.
`04-blocking-and-first-deploy/11-first-deploy-safety.md` holds the design, the defaults and the
tests, and this file does not repeat them. What is left here is what the walk changes. The cost
of one recursive query. The RA bit, now that recursion does not mean forwarding. And the place
in the pipeline where a refusal has to happen.

The modes the phase plan named, which were deny, allow, private-only and an access list, are
one list rather than four modes. The Design section says why, and it is a decision this file
records rather than one it makes again.

## Why

An open resolver is a weapon. A server that resolves for anybody answers a forged
query with a large answer aimed at a victim, which is a reflection attack. It also spends its
own network on strangers.

Recursion makes the second half worse. A forwarded query costs one query out and one answer
in. A walk from the root costs up to 64 queries, several sockets and a second of wall clock.
So the access list that was a courtesy on a forwarding server is a cost control on a
recursive one. The place it is read matters more than it did.

The first half is unchanged by recursion and was never about cost. A query this server has no business answering
is refused whether answering it is cheap or expensive.

## Spec

No document says who is allowed to ask. It is policy, and the documents say only what to
answer.

### What a refusal looks like

[RFC 1035](https://datatracker.ietf.org/doc/html/rfc1035) section 4.1.1 defines the REFUSED
response code as the server refusing to perform the operation for policy reasons. That is the
answer, and phase 04 already sends it.

The RA (recursion available) bit says whether recursive query support is available in the
server. The wording is about the server rather than about one client, and the deployed practice
is narrower: a server that refuses to recurse for a client clears the bit in that refusal, so a
stub reads one answer and stops asking.

### Recursion desired, and what it asks for

A query with the RD (recursion desired) bit set asks this server to do the work. A query
without it asks only for what this server already holds, which is a zone or the cache.

[RFC 1034](https://datatracker.ietf.org/doc/html/rfc1034) section 4.3.1 and RFC 1035
section 7.1 are the two places that describe the pair. A server that is asked without RD
answers from its own data and does not chase anything.

### What the documents leave open

Whether to refuse a query with RD clear from a client outside the list is policy. The
documents do not say, and the two readings are both defensible: such a query costs nothing
beyond a lookup, and it also tells a stranger what is in this cache.

Phase 04 settled it, and the Design section names the answer.

## Design

### What phase 04 built

Four things, and this file adds nothing to any of them:

- `allow_recursion` in `node.toml`, a list of addresses and subnets, with loopback and the
  private ranges as the default. At most 64 entries, because every query that needs recursion
  reads the whole list.
- `Recursion::allows` in `ariadne-core`, which is one pass over those prefixes.
- A REFUSED answer with the RA bit clear for a client outside the list.
- The rule that a cached answer needs the list as much as an upstream one does, and that a
  local zone is answered anyway.

That last rule is the one worth repeating here, because it is the one people get wrong. A
cache hit is the product of work this server did for somebody else, so handing it to a
stranger is handing out the work. A zone this server holds is its own data, and answering it
costs nothing and hides nothing.

### The list, and not four modes

The phase plan named four modes: deny, allow, private-only and an access list. There is one
list, and the four modes are values of it.

Deny is the empty list. Private-only is the default list. Allow is `0.0.0.0/0` beside `::/0`,
which is every client. An access list is any other list an operator writes. A mode name on top of that is a second way to say the same
thing. Then a file says both and means two things.

This is the shape phase 04 chose and the shape `manual/configuration.md` documents. Naming the modes again here gives one
setting two interfaces.

### Where the refusal happens

The order matters more on a recursive server than on a forwarding one, and the rule is already
in phase 04: the access list is read before anything is fetched.

What recursion adds is how much that saves. A refusal before the walk costs one comparison
against a list of at most 64 prefixes. A refusal after it costs the walk. That is up to 64
queries sent for somebody this server was never going to answer.

So the list is read where `Policy::route` decides that a name is not a zone's and not a
forward's. That is before any query goes out. `01-iterative-resolution.md` puts the recursive
mode on that same arm, so the check covers it without a second place to forget.

### The RA bit now that recursion is not forwarding

One function answers whether this server offers recursion, and phase 04 named it
`forwards_anything`. Recursion makes that name wrong, and `01-iterative-resolution.md` already
carries the task to rename it and widen its answer to include the recursive mode.

What the bit does in a refusal is unchanged. Phase 04 clears it for a client outside the list,
and this file keeps that rather than arguing from the wording of RFC 1035.

An earlier draft of this file said the opposite. It argued that the bit is about the server, so a
refused client still sees it set. It also argued that clearing it leaks which addresses are
allowed. Both
halves are wrong. The response code already tells that client it is not allowed, so nothing
leaks. And a stub reading RA set beside REFUSED learns nothing about whether to ask again.

So the rename widens what the bit says on an answer this server does recurse for. It changes
nothing about a refusal.

### A query with RD clear

There are two cases and phase 04 answers them differently. This file states both, because an
earlier draft of it described only the first and got the second wrong.

A client outside the list is refused whether RD is set or not, and the refusal happens before
the cache is read. The reason is the cache itself. A query with RD clear from a stranger asks what
this server resolved for its own clients. That is a list of the names this network visits.
A resolver that answers it from outside leaks its clients' browsing to anybody who asks.

A client inside the list with RD clear is answered from a zone or from the cache. Where neither
holds the name, the answer is REFUSED. Forwarding it or walking for it recurses for a
client that asked this server not to. The code says so where it does it.

Recursion adds one temptation here and the answer is no. The walk builds a store of zone cuts,
so this server knows name servers for zones it is not authoritative for. A referral built out of
that store is one possible answer to an RD-clear miss. It is refused instead, because that store
is not answer data, and `01-iterative-resolution.md` keeps it out of every answer for that
reason.

The cost of all this is one case nobody has: a stub that deliberately asks without RD and
belongs to a network this operator did not list. Such a stub is misconfigured whichever way this
server answers.

### What this file does not own

The access list says who is allowed to ask. It says nothing about how much. A client inside
the list can still spend this server's whole budget.
`07-rate-limiting.md` owns that, with a rate per prefix and the bypass list beside it.

Nothing here changes per client group either. A group decides what is blocked
(`04-blocking-and-first-deploy/06-client-groups.md`). Recursion is decided by the address alone,
and no group can widen or narrow the list. The group is still looked up for every query,
refused ones included, because the query log row names the client. An earlier draft of this
file said the refusal skipped that lookup, and review found the code does not. The refusal is
not free either: the list holds up to 64 prefixes and every one of them is read.

### What was built

The tests landed in the `recursing` module of the pipeline, against a root on loopback. One of
them found a defect. A client inside the list with RD clear was refused even for a name the
cache held. `ask_elsewhere` refused before it reached `resolve`, which is where the cache is
read. The section above describes what phase 04 was meant to do, and phase 04 did not do it for
the cache. `ask_elsewhere` now reads the cache for such a query, under the same rules as
`resolve`, and refuses only where the cache misses. A query with checking disabled or with
DNSSEC OK set does not read it, as in `resolve`. The fix covers the forwarding mode as well,
because both modes reach that function. The refusal on a miss is not counted under
`dns_refused_total` with `reason="recursion"`, because the list allowed that client.

The test that the RA bit is set in the recursive mode with no forwarders was already there,
from the wiring of `01-iterative-resolution.md`: `the_recursive_mode_walks_to_the_answer`.

## Tasks

- [x] A test that the recursive mode is behind the same access list as the forwarding one, at
      the same place in the order, so no query leaves this server for a client outside it.
- [x] A test that the RA bit is set in the recursive mode with no forwarders, which is what the
      rename in `01-iterative-resolution.md` is for. A refusal keeps the bit clear, as phase 04
      already has it.
- [x] `manual/configuration.md` gains one paragraph under `allow_recursion`: what it costs now
      that a query can cost a walk. The row itself is already there from phase 04.
- [x] `manual/troubleshooting.md` gains the recursive case to the REFUSED entry it already has,
      because the answer an operator sees is the same and the cost is not.
- [x] A client inside the list with RD clear answered from the cache, which phase 04 refused.
      Found by the tests of this file.

## Testing

Phase 04 tested the list itself. These are the tests recursion adds.

- **A client outside the list sends no query anywhere.** With `resolution = "recurse"` and a
  fixture root, a query from an address outside the list is answered REFUSED and the fixture
  receives nothing. That is the assertion that the check is before the walk rather than after
  it.
- **The RA bit is clear in that refusal**, which is phase 04's behavior and what tells a stub
  to stop asking.
- **The RA bit is set on an answer this server does recurse for**, in the recursive mode with no
  forwarders, which is what the rename is for.
- **A query with RD clear from outside the list is refused too**, and the cache is not read,
  which is what keeps a stranger from learning what this network visits.
- **A client inside the list with RD clear is answered from the cache.** The name is warm, the
  answer comes back, and the fixture receives nothing.
- **The same client with a cold cache is refused**, and the fixture still receives nothing. No
  referral is built out of the delegation store.
- **A local alias that leaves the zone sends nothing with RD clear.** The zone answers the CNAME
  and the target is not chased, which is the recursive version of a rule phase 04 already has.
- **A name in a local zone is answered for a client outside the list**, which is phase 04's
  rule and this file's proof that recursion did not change it.
- **An empty list refuses everybody and still answers a zone.**

## References

- [RFC 1035](https://datatracker.ietf.org/doc/html/rfc1035) section 4.1.1 for REFUSED and the
  RA bit, and section 7.1 for what RD asks of a server.
- [RFC 1034](https://datatracker.ietf.org/doc/html/rfc1034) section 4.3.1 - a server answering
  with and without recursion.
- `04-blocking-and-first-deploy/11-first-deploy-safety.md` - the list, the defaults, the
  refusal and the tests, all of which landed there.
- `01-iterative-resolution.md` - the routing arm the recursive mode sits on, and the rename of
  the function that answers the RA bit.
- `07-rate-limiting.md` - how much a client inside the list is allowed to ask for.
- `04-blocking-and-first-deploy/06-client-groups.md` - what a group decides, which is not this.
