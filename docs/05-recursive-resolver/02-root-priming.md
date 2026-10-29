# Root priming

Tracked in [#47](https://github.com/bitcldr/tadoru/issues/47).

## What

The walk starts at the root, so it needs the root's servers. Priming is the query that
gets them. The server asks one address it was configured with for the NS records of the
root zone, and stores the answer. Every walk after that reads the stored set.

The configured addresses are hints and nothing more. They are a way to reach one root
server once. What the server keeps and uses is the answer that root server gave, with its
own lifetime. A hint is never data, and it is never served to anybody.

This file also decides where the hints come from. A list ships inside the build, so a
first start needs no file and a missing file cannot stop the server. An operator with
their own root replaces the list with a setting.

## Why

`01-iterative-resolution.md` asks the delegation store for the closest zone it knows, and
with an empty store that is the root. Nothing fills it. Without this file the recursive
mode has no first question to ask.

The reason it is a query rather than a constant is that the root changes. A root server
gets a new address, and a build compiled a year ago still holds the old one. The hints
only have to be good enough to reach one server once, and the answer that comes back is
current. [RFC 9609](https://datatracker.ietf.org/doc/html/rfc9609) exists to say exactly
this, and it is the document this file implements.

A second reason is cost. A cold start with a hundred clients behind it must send one
priming query, not a hundred. The single-flight this crate already has makes that true,
and the design section says how.

## Spec

Every rule below is from RFC 9609. This file writes "requires" where that document is
binding and "recommends" where it gives advice.

### The query

The query is one question: the name is the root, the type is NS, and the class is IN
(section 3). It goes to one of the configured addresses over UDP or TCP.

Three recommendations come with it. The RD (recursion desired) bit is 0, because a root
server is authoritative rather than recursive. The source port is random, which
[RFC 5452](https://datatracker.ietf.org/doc/html/rfc5452) asks for against an on-path
attacker. And the query carries EDNS, which is
Extension Mechanisms for DNS ([RFC 6891](https://datatracker.ietf.org/doc/html/rfc6891)).
It announces a reassembly size of at least 1024 octets. That is room for the answer and
most of its addresses.

The size is not a promise. A root server that cannot fit the answer truncates it. Then the
same question goes over TCP, which the transport already does for any reply.

The target is picked at random from the list (section 3.2). Other ways of picking exist,
and the document recommends the random one for priming. Every root server answers the same
question equally well, and a fixed order sends every resolver in the world to one
address.

### When it runs

The document recommends sending a priming query only where it is needed: the cache is
empty, or the root NS record set expired (section 3.1). The root NS set is not special
otherwise. It expires on its own lifetime like any record set.

A resolver is allowed to fetch the set again before it expires. One rule comes with that. Such a resolver
sends those queries to the addresses in its cache rather than to the configured ones. So an
outdated hint costs nothing while the server is running.

### When it fails

A priming query that gets no response requires a retry against a different address from
the configuration (section 3.1). That is the one binding rule about timing, and it is what
makes a dead root server a non-event.

### What a good response looks like

Section 4.1 gives four requirements for the response. The response code is NOERROR. The
AA (authoritative answer) bit is set. The answer section holds an NS record set. The
authority section is empty. The additional section carries the A and AAAA records of those
name servers.

Two recommendations follow. The response is treated as an ordinary DNS response, so the
records go where records go and keep their own lifetimes. And the resolver does not expect
thirteen NS records, because some root servers have historically answered with fewer.

### When the addresses are missing

A response can name a root server and carry no address for it (section 4.2). Retrying
helps nothing, because a server that leaves addresses out answers the same way again. The
resolver asks for the A and AAAA records of that name directly instead.

The TC (truncated) bit is no help here. The document expects no root server to set
it for a missing address, and many do not set it. Section 4.2 quotes the truncation rule of
[RFC 9471](https://datatracker.ietf.org/doc/html/rfc9471) and then declares it
inapplicable. A priming response is not a referral, and its addresses are not glue.

### The hints themselves

Section 2.1 says the configuration is a list of IP addresses, in any format that yields
addresses for at least some root servers. A file that also carries the root server names,
which is what the published hints file does, is harmless. The names are not useful in
priming, because the query asks for them and the answer supplies them.

### DNSSEC

The document sets no requirement here (section 3.3). The root NS set is signed and a
validator can test it. The addresses cannot be tested today, because the zone the root
server names live in is unsigned. So validation of a priming response buys the NS set and
not the addresses, and this phase has no validator at all.

The priming query goes with the DO (DNSSEC OK) bit clear where the walk does not
validate. Phase 07 sets it where the walk validates, and judges the NS set, and
`07-dnssec-validation` owns that change. The code for it is built, and it runs where
validation is on, which is the default. Phase 07 made that the default, and the index then marked
RFC 9609 `done`. Everything else in the document is built.

## Design

Crate `resolver`, one new module, and one new setting.

### Where the hints live

A list of addresses compiled into the build, and a setting that replaces it:

```toml
# server.toml
# root_hints = ["198.41.0.4", "2001:503:ba3e::2:30"]
```

Two decisions in that one line.

It is addresses rather than a file. RFC 9609 section 2.1 asks for a list of addresses, and
the names in a published hints file are not read during priming. A file format carrying names is a format this server
half-reads, and half-read files are where surprises live. An operator who has a hints file copies the addresses out of it.

It is in `server.toml` rather than `node.toml`, because it is about how this server
resolves rather than about this machine. Every node of a cluster primes from the same
list.

The built-in list is the published one, from `https://www.internic.net/domain/named.root`.
A comment beside it names the source and the date it was taken. A test holds the count, so
a hand edit that drops a line fails the build rather than the next cold start. Refreshing
it is a task like refreshing any vendored data, and the file says so.

An empty list is refused. A server in the recursive mode with no way to reach a root
answers nothing. An empty list is a mistake rather than a choice.

What was built holds a hint to more than the plan did. It is one IP address with no port, at most
64 of them, none named twice, and each a host on a network. That last rule is the one the walk
holds, in `tadoru_core::destination`, so a hint the reader takes is one the walk asks. The
built-in list stays in `resolver`, and the configuration records only whether a list was
written. So `server.toml` has no line to uncomment for it. The built-in list has no spelling
there, and writing the 26 addresses back pins a list the server means to follow. For the same
reason, `tadoru config show server.root_hints` answers with a comment saying the built-in list
is in use. A hint that is one of this node's own listeners on port 53 is refused as the change is
applied. A forwarder that is one is refused the same way. Priming then asks this server for the
root, and this server asks itself.

### The module

`priming.rs` in `resolver`, with one type and one method:

```rust
pub struct Priming {
    hints: Vec<IpAddr>,
    exchange: Exchange,
    delegations: Arc<Delegations>,
    inflight: InFlight<PrimingKey>,
    /// The shortest wait between two priming attempts that both failed.
    retry_floor: Duration,
}

impl Priming {
    /// The root delegation, priming first where the store holds none that is
    /// usable. A delegation with an NS set and no live address is not usable,
    /// because the walk cannot ask a name.
    ///
    /// `walk` is the caller's, so every query this sends is charged to the
    /// caller's budget and every send counts once. `deadline` is the caller's for
    /// the same reason: priming inside one client's query cannot outlive it.
    pub async fn root(
        &self,
        walk: &mut Walk,
        deadline: Instant,
    ) -> Result<Delegation, PrimingError>;
}
```

`root` is the only entry point, and the walk calls it wherever it needs the root. So "only
where it is needed" is a property of the code rather than a rule somebody has to remember:
a store that holds a live root NS set answers without a query.

What was built puts priming on `Iteration` rather than on a type of its own. `Iteration::root`,
`prime` and `chase` live in `priming.rs`, and they share the walk's transport, its delegation
store and its test routing. A second type held a copy of each. The state that priming alone
needs is one shared value on `Iteration`: the hints, the single-flight and the time the last
failure ended. `Iteration::with_hints` and `Iteration::with_retry_floor` set the first and the
last. A failed priming answers `IterationError::Priming`, which is never the network's failure,
so nothing caches it.

### One query for a burst

A cold start takes every waiting query to the same place. `InFlight`, which this crate
already has for coalescing upstream requests, makes the first caller the leader and parks
the rest. The leader primes, and every waiter gets the same delegation.

That is the same mechanism `02-forwarder-and-cache/04-request-coalescing.md` describes,
reused rather than written again. The key is the root zone, so there is one slot. The leader
writes the store before it hands the delegation over, and a waiter reads the store once more
after it joins. So a waiter that joined after the hand-over finds the root rather than waiting on
a channel that already sent. A waiter waits no longer than its own deadline.

Review found four more rules for the single-flight, and each is in the code now. A caller that
becomes the leader reads the store and the cooldown again. Between its first look and the join,
another leader can prime or fail and go. A test that saw two primings for one cold start found
this as well. What the roots said is shared with every waiter. What the leader's own budget,
deadline or sockets did is not, so a waiter behind a leader with a shorter deadline asks again. The
leader stores the root before it answers, and only a delegation the store takes counts as primed.
And the single-flight of priming feeds no metric. Its gauge of one or zero overwrote the
pipeline's count of questions in flight.

The queries priming sends spend from the caller's budget without holding the address to the
question. The walk holds an address to one exchange per question. So a priming that asked a root
server for its own address stopped the walk from asking the same question for a client. Each
response the rules refuse counts against the refused-reply bound. The direct chase counts what
went out rather than exchanges.

The leader does the work inside its own call rather than in a task of its own, which is how
that mechanism already works. So the borrow of its `Walk` is the leader's own borrow, and
nothing has to be shared across tasks. A waiter spends nothing from its budget, because it
sent nothing. Where too many questions are already in flight, `Joined::Refused` answers at
once rather than queueing behind a limit nobody can see.

### Reading the response

The acceptance rules of section 4.1 go in one function with no IO, beside the reader of
`01-iterative-resolution.md`:

```rust
/// The root delegation a priming response carries, or why it is not one.
fn primed(response: &Message<'_>) -> Result<Delegation, Refused>;
```

It tests the question section first. A response whose question is not the root, NS and IN
is a reply to somebody else's query, whatever else it holds. Then it tests the response
code, the AA bit, and the empty authority section.

The NS set has to be about the root and of class IN. An echoed question proves what the
sender read, and the records prove what it said, so both are tested. An NS set owned by
anything but the root is a reply about another zone. The addresses are held to class IN as
well, which is the rule the walk applies to every record it reads. Then it keeps the addresses of the additional section for the
names that NS set holds. That is the same bailiwick rule the walk uses for glue. An address for
a name the NS set does not name is dropped.

The two halves of the response are not ranked alike. The NS set comes from the answer
section of a reply with AA set. So it is `Source::Answer`, the highest rank there is. The addresses come from the additional section, so they are `Source::Additional`, the
same rank as glue. RFC 2181 section 5.4.1 ranks them that way, and treating an additional
record as an answer is what that section refuses.

So a primed NS set outranks anything a later referral says about the root. A primed address
is replaced by an address a zone answers with, which is what a direct query for a root
server's name produces.

The plan also put the NS set in the answer cache, and what was built does not. The walk writes
nothing to the answer cache. The pipeline stores a client's answer after its rebinding test, and
a record written around that test reaches clients untested (`01-iterative-resolution.md`). A client asking for the root's NS records is walked like any
other question. The root answers it with AA set, and the pipeline caches that answer. The
boundary of `01-iterative-resolution.md` holds either way: no client reads the delegation store.

Fewer than thirteen names is not an error. The count is logged, because an operator
watching a cold start wants to see what came back.

What was built adds two refusals to the plan's. A root server whose name the response shows to
be an alias is dropped. That is RFC 2181 section 10.3, and the walk holds the same rule for any
name server. A response that names more servers than the delegation store takes is refused
whole rather than cut. The sender chooses the order of the section, so cutting it lets the
sender choose which servers stay. `Refused` names each reason, for the log line.

Review added three more. A truncated response is refused, as a guard for a caller that did not
ask again over a stream. A CNAME at the root beside its NS set is a response that says two things
about one name. A server name below a DNAME is an alias of the rewritten name, so it is dropped
like a CNAME. The walk's reader holds the same rule. A record repeated in a response
counts once, because `RecordSet::new` now holds each record of a set once (RFC 2181 section 5).

The list compiled into the build is `ROOT_HINTS`. It holds the 26 addresses of the file
published on 2026-09-24, one of each family for each of the thirteen servers. A test holds the
count and the families. It also holds that no address is there twice, and that the walk sends to
every one of them.

### Missing addresses

A name with no address in the response is resolved on its own. It uses the same nested
lookup the walk uses for a name server outside a child zone. Those lookups spend from the
walk's budget. So a root that answers with thirteen names and no addresses cannot cost
thirteen resolutions on top of the query that needed one.

Those direct queries go through `Exchange` to the address that answered the priming query,
and not through the walk. A root server is authoritative for the zone its own names live in,
so it answers them itself. Starting a recursive walk for them instead needs a root
delegation, which is the thing being built, and that is a circle.

A direct reply is held to the same rules as any answer. NOERROR, AA set, and records of
exactly the name and type asked for. A CNAME is refused, because RFC 2181 section 10.3 says
a name server's name is not an alias. The reply is an authoritative answer, so its address
set joins the root's delegation at the `Answer` rank. It outranks the address the same name had
from an additional section. It stays out of the answer cache, for the reason the NS set does.

A private root is not held to that, and the file says so rather than assuming. An operator's
own root is not always authoritative for the names of its own servers. So a direct query
that fails there is not an error: priming keeps the addresses it has, and the next hint is
the way on where it has none.

Priming keeps every address the response gave, and it chases the missing ones while fewer
than three servers have one. Three survives a dead server and a bad route, which one does
not. An earlier draft stopped as soon as one address was known, and review took it apart:
one address is one bootstrap path, and losing it loses the root.

The chase is bounded at eight queries, which covers four names in both families. A root that
answers with thirteen names and no addresses is not worth twenty-six queries out of a
client's budget of sixty-four. Priming succeeds with at least one usable address, and the
next refresh fills in more.

The bound counts what went out, and each exchange of the chase gets what is left of it as its
allowance, so the last one stops inside eight, a truncated datagram at seven included. A test
that reserved the most one exchange can send, five, stopped the chase after four ordinary
questions, short of three servers. Review found it when that most went from four to five. Every
query of priming spends from the budget of the walk of the caller as it goes out.

### Failure, and not hammering

A priming query with no response goes to another address from the hints, which section 3.1
requires. The list is walked in a random order, and every address gets one attempt inside
the caller's deadline.

A response that fails the acceptance rules counts the same as no response. The next
address gets the query, because a root server answering something strange is not a reason
to stop asking the others.

A priming that failed against every address answers the caller with a failure, and
`retry_floor` then holds. Only that failure starts it. A priming that the caller's budget or
deadline cut short says nothing about the roots, so the next caller primes at once. It is a cooldown rather than a sleep, so a caller
inside it is refused at once rather than parked. A network with no route to any root then
costs one failed answer per query rather than thirteen queries. The floor is a few seconds rather than a
minute. A route that came back is worth finding quickly. The log line says which addresses
were tried.

A failed priming is not stored as a failure of the root zone. It is this server's own
failure to reach anybody, which is the rule `01-iterative-resolution.md` states about what
gets cached.

### Refreshing before it expires

The store holds the root NS set with the lifetime the root gave it, which is six days
today. A set inside its last tenth of life is fetched again by the query that touched it.
The fetch goes to the addresses in the store rather than to the hints, which section 3.1
asks for. Where every stored address fails, the hints are the fallback, because an outdated
hint beats no root at all.

Three rules make that refresh safe. It is the same single-flight as a cold priming, so a
busy server refreshes once. The caller gets the set that is still live rather than waiting
for the fetch. And a refresh that fails changes nothing. The live set stays until it
expires, and the next query tries again.

The refresh is not a background timer. A timer wakes a server that nobody is using, and
the set is only interesting to a query. So the refresh rides on the next query. A server with
no traffic primes again once traffic returns.

What was built runs the refresh in a task of its own, with a walk of its own. Its deadline is 30
seconds, because nobody waits for it and a few dead stored addresses cost a timeout each before
the hints. Review found the first deadline of 4 seconds spent before any hint was asked. A
response whose NS set is already dead, such as one with a lifetime of zero, is refused. Merged, it
changes nothing, and the refresh then reported the old set as a new one. Every failed refresh
logs a warning and counts as a priming failure, but only a cold priming starts the cooldown. The caller already holds the live set,
so none of its budget goes to the refresh. The refresh takes the same single-flight slot as a cold
priming. A caller that finds the slot taken does not start a second one. A cold caller that
arrives after the set died waits for the refresh like any waiter. Only a query that reads the root
starts a refresh. A name in a zone the store already knows goes to that zone's servers and never
reads the root.

### What an operator sees

One log line per priming, at info level, with the address asked, the number of names that
came back, and the number of addresses. One counter for priming attempts and one for
priming failures, under the `dns_` prefix the rest of the metrics use. They are
`dns_priming_attempts_total` and `dns_priming_failures_total`. A priming that fails logs a warning
naming every address it tried.

`manual/configuration.md` gains the `root_hints` row. `manual/troubleshooting.md` gains
the refusal an operator meets where every root is unreachable, which is a SERVFAIL with a
log line naming the addresses tried.

## Tasks

- [x] The built-in hint list, from the published file, with a comment naming the source and
      the date it was taken, and a test that holds the count.
- [x] `root_hints` in `server.toml`: a list of addresses, the built-in list as the default,
      an empty list refused, and a row in `manual/configuration.md`.
- [x] `primed`, the acceptance function. The question is the root, NS and IN. The response
      code is NOERROR and AA is set. An NS set is in the answer and the authority section is
      empty. Addresses are kept only for the names that NS set holds.
- [x] `Iteration::root`, which answers from the store where it holds a usable set and primes
      where it does not. It takes the caller's `Walk` and deadline, so its queries are
      charged and bounded like any others.
- [x] The query itself: RD clear, DO clear, EDNS announcing at least 1024 octets, and a
      random target from the list. Phase 07 sets DO where the walk validates, which is the
      default.
- [x] `InFlight` around the priming query, so a cold start with a hundred waiting clients
      sends one.
- [x] A different address after no response, which RFC 9609 section 3.1 requires, and after
      a response the rules refuse. Every address is tried inside the caller's deadline.
- [x] `retry_floor` as a cooldown between two failed primings, refusing a caller at once
      rather than parking it, so an unreachable root does not turn every query into a
      burst.
- [x] Direct A and AAAA queries while fewer than three servers have an address, sent through
      `Exchange` to the address that answered, spending from the caller's budget, and
      bounded at eight.
- [x] Every direct reply held to NOERROR, AA, the exact name and type, and no CNAME, with
      its address set joining the root's delegation at the `Answer` rank. It stays out of the
      answer cache, because the walk writes nothing there.
- [x] The NS set stored at `Source::Answer`, and the addresses at `Source::Additional`,
      which is the rank RFC 2181 section 5.4.1 gives them. The NS set stays out of the answer
      cache, and a client's question for it is walked and cached like any other.
- [x] The NS set held to the root as its owner and to class IN, and the addresses to class
      IN, so an echoed question is not the only thing tested.
- [x] The refresh inside the last tenth of the lifetime, sent to the addresses in the
      store, falling back to the hints where those fail. It is single-flight, it answers
      from the live set at once, and a failed refresh leaves that set alone.
- [x] The log line and the two counters.
- [x] `manual/troubleshooting.md` gains the unreachable-root refusal, with the message an
      operator reads.
- [x] `docs/00-project/03-rfc-index.md`: RFC 9609 moves off `planned`, and RFC 8109 keeps
      its row as the document 9609 replaced.

## Testing

**The acceptance function, over hand-built responses.** No socket, one test per rule:

- **A good response becomes a delegation**, with the NS names and their addresses.
- **A response without AA is refused**, because an unauthoritative root answer is somebody
  else talking about the root.
- **A response with a failure code is refused.**
- **An empty answer section is refused**, whatever the additional section holds.
- **A non-empty authority section is refused**, which is section 4.1 read literally.
- **Eleven names are accepted.** Fewer than thirteen is normal, and the count is reported
  rather than judged.
- **An address for a name the NS set does not hold is dropped**, which is the same
  bailiwick rule the walk uses.
- **A response with no addresses at all is accepted**, and the names come back as servers
  with nothing known yet.
- **A response answering another question is refused**, whatever else it holds.
- **An NS set owned by anything but the root is refused**, which is a reply about another
  zone.
- **A record of another class is not read**, in the NS set and in the addresses.

**The priming itself, against a fake root on loopback.**

- **A cold store primes once and then answers from the store.** The second call sends
  nothing.
- **A hundred callers at once send one query.** The counter of queries says one, and every
  caller gets the same delegation.
- **No response moves to the next address.** The first two hints are dead, the third
  answers, and the walk continues.
- **Every address dead answers a failure**, and the second attempt inside `retry_floor` is
  refused at once rather than parked.
- **The attempt after `retry_floor` sends again**, so a route that came back is found.
- **A root server named with no address gets a direct query** to the address that answered,
  and its address joins the delegation. The walk is not used, because the walk needs the
  root.
- **The chase stops at three usable servers**, and a response that already carries three
  addresses starts no direct query at all.
- **A direct reply that is a CNAME is refused**, and that server stays unusable.
- **A direct reply without AA is refused**, and priming still succeeds on the addresses it
  has.
- **A response the rules refuse moves to the next address**, the same as no response.
- **A set inside its last tenth of life is fetched again**, and that fetch goes to a stored
  address rather than to a hint. The caller gets the live set without waiting.
- **A failed refresh leaves the live set alone**, and the next query tries again.
- **A refresh whose stored addresses all fail falls back to the hints.**
- **The primed NS set outranks a referral about the root**, and a primed address is
  replaced by one a zone answered with. That is the rank field doing its job.
- **A client asking for the root's NS records is answered from the answer cache**, not from
  the delegation store.

**By hand, against a running server.**

```bash
# With resolution = "recurse".
dig @127.0.0.1 -p 5300 . NS              # the primed set, from the answer cache
tadoru metrics | grep priming            # one attempt, no failures
```

## References

- [RFC 9609](https://datatracker.ietf.org/doc/html/rfc9609) - priming queries. Section 3
  for the query and 3.1 for timing and failure. Section 3.2 for the random target and 4.1
  for a good response. Section 4.2 for missing addresses and 2.1 for the hints.
- [RFC 8109](https://datatracker.ietf.org/doc/html/rfc8109) - the document RFC 9609
  replaced.
- [RFC 5452](https://datatracker.ietf.org/doc/html/rfc5452) - why the source port is
  random.
- [RFC 6891](https://datatracker.ietf.org/doc/html/rfc6891) - EDNS, and the reassembly size
  the priming query announces.
- [RFC 9471](https://datatracker.ietf.org/doc/html/rfc9471) - the truncation rule that does
  not apply to a priming response.
- `01-iterative-resolution.md` - the walk this feeds, the delegation store, and the ranking
  the primed set takes part in.
- `02-forwarder-and-cache/04-request-coalescing.md` - the single-flight this reuses.
- `07-dnssec-validation` - where the DO bit on a priming query comes back.
