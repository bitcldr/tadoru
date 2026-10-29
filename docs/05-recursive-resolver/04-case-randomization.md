# Case randomisation, and the rest of RFC 5452

Tracked in [#49](https://github.com/bitcldr/tadoru/issues/49).

## What

The walk writes the outbound name in a random mixture of upper and lower case. It then
refuses a reply whose question does not come back with the same mixture. `WwW.eXamPLe.CoM`
and `www.example.com` are one name to every server, so the mixture costs nothing. It carries
one bit per letter that an off-path attacker has to guess.

The rest of the file is the measures of
[RFC 5452](https://datatracker.ietf.org/doc/html/rfc5452), which is the document about
refusing a forged answer. Three of them landed in phase 02 with the upstream client, and
this file names them rather than building them again. It adds the one nobody has: an
operator's way to keep the resolver off certain source ports. Two more belong to other files
of this phase, and the Design section says which.

## Why

A forged answer poisons the cache. An attacker who cannot see the query has to guess what
to put in a reply. Every bit the resolver checks is a bit they have to get right.

The transaction identifier is 16 bits, which is 65536 guesses. That was enough in 1987 and it is not enough now. An
attacker who can make this server ask a question sends thousands of guesses while the real
answer is in flight. The Kaminsky attack of 2008 is that idea done well. The source port adds about 16 more bits, and that is what RFC 5452 is
for.

Case randomisation adds one bit per letter in the name. `www.disney.com` gains 12 bits and
`cia.gov` gains 6, which the draft that proposes it calls an unfortunate side effect. It is
free: no extra query, no extra byte, and no cooperation from the other end beyond copying
the question back, which is what every server already does.

The reason to want all of it is the state of this build. There is no validation until phase
07, so nothing proves an answer came from the zone it claims. Until then the bits are the
defense.

## Spec

Two documents. RFC 5452 is a standard, and the case trick is a draft that expired without
being adopted.

### What a reply must match

RFC 5452 section 9.1 requires a resolver to match a reply against all six attributes of the
query. The source address against the address the query went to. The destination address
against the address it went from. The destination port against the source port. The
identifier, the name, and the class and type. A mismatch in any of them requires the reply to
be treated as invalid.

The matching happens before any rule about how far the data can be trusted. Those rules are
RFC 2181 section 5.4.1 and the ranks of `01-iterative-resolution.md`. A reply that is not an
answer to our query is not data at all.

### Unpredictable identifiers and ports

Section 9.2 requires an unpredictable identifier over the whole range from 0 to 65535. A
counter is predictable, and a weak generator leaks its own state, which section 9.2.1
explains.

The same section requires an unpredictable source port from a range as large as is
practicable. It also requires several different source ports at once where several queries
are outstanding. Section 7.1 takes the range as about 64000 ports, because the ports below
1024 are not always available.

Three recommendations sit beside those requirements. A resolver with several addresses uses
them unpredictably, which is `09-outbound-network.md`. A resolver offers a way to avoid
certain ports. And a resolver with a cryptographic guarantee on the answer, such as TSIG,
is allowed to relax the rules and rely on that instead.

### Two more rules

Section 6 says to accept data only where the sender is authoritative for the name or for a
parent of it. It names the simple form of that: accept only data inside the zone the query
was aimed at. That is the bailiwick rule of `01-iterative-resolution.md`.

Section 9.3 allows a resolver that detects an attempt at forgery to abandon the query over
UDP and send it again over TCP.

### The case trick

[draft-vixie-dnsext-dns0x20](https://datatracker.ietf.org/doc/html/draft-vixie-dnsext-dns0x20-00)
proposes the encoding. One random bit per letter goes into the 0x20 bit of each
byte in two ranges: 0x41 to 0x5A, and 0x61 to 0x7A. Those are `A` to `Z` and `a` to `z`. A
responder treats the result as the same name, and the requestor does not.

It works because a responder copies the question section back. The draft calls that a way to carry information from the
requestor to itself. It asks for the copy to be exact, bit for bit.

The matching tuple it names is the address, the port, the identifier, the name, the class
and the type, which is RFC 5452's list. The difference is that the name is compared
including the case.

On a mismatch, the draft says to discard the reply. Then drop that server's addresses from
the list to try, and carry on with the rest. The transaction still succeeds through
a server that copies correctly. It also asks for a line in the operations log. The count
of mismatches is how an operator learns about an attack or about a middlebox.

Servers that do not copy the case exist. The draft's own testing found every widely used
implementation copying bit for bit. It found a small set of rare or private servers rewriting
the bits, usually to lower case. The remedy it gives is to retry the whole sequence with
fresh randomness. It warns that a fallback with a weaker security profile is a fallback an
attacker forces a victim into.

One implementation rule comes with it. The requestor keeps the original name and puts it back
into the reply before reading the other sections. A compression pointer often points at the
question. Without that, the randomised case reaches the cache and then the
answers this server gives.

### The draft's standing

It expired in September 2008 and was never adopted, so it carries no standing in the IETF
process. This file implements it anyway, because the widely used resolvers do and because
the cost is one function. The file says this out loud rather than citing the draft as though
it were a standard.

## Design

### What already exists

Phase 02 built three of the RFC 5452 measures into the upstream client, and this file adds
nothing to them:

- `bind_ephemeral` takes a fresh socket per query on a port the kernel picks, which is the
  unpredictable port and the several ports at once. The range is the kernel's own ephemeral
  range rather than the 64000 ports section 7.1 counts. On Linux that is about 28000 by
  default, and widening it is a system setting rather than something this server does.
- `transaction_id` reads a ChaCha generator seeded from the operating system, which is the
  unpredictable identifier over the full range.
- `answers` holds the matching rules of section 9.1, less the two the connected socket
  enforces by itself.

A late reply to a finished query arrives at a closed port rather than at the matching
function. That is a property of the socket per query rather than a rule anybody wrote.

Two measures are not this file's. Section 6's rule about accepting only data the sender is
authoritative for is the bailiwick rule of `01-iterative-resolution.md`, which the walk's reader
now holds. Section 9.2's recommendation to use several source addresses unpredictably is
`09-outbound-network.md`, which built it as `outbound_addresses`. Review found this file claiming one gap where
there are three.

### What was built

The case sequence lives inside `UpstreamClient::exchange`. The stream after a truncated datagram
and the retry without an OPT record live there too. All three are ways one exchange asks one
address. The caller says what a mismatch costs with `OnMismatch`. `MoveOn` gives the server up
for the question, and the walk then asks the next server of the zone. `Escalate` runs the three
steps: randomised over UDP, randomised over TCP, and then in the caller's case. The sequence
spends three queries at most. An exchange that ran it skips the retry without an OPT record. The
retry without the record can run the sequence's last step, so one exchange charges five at most:
two datagrams and three streams. Every step takes its query from the allowance of the address
(`02-forwarder-and-cache/01-upstream-client.md`), and a step with no stream left ends the
exchange with the reply in another case. The text here said four until the allowance was
planned.

The walk moves on from every server of a zone that has more than one. Where no server answered
and one of them replied in another case, the first such server gets the rest of the sequence.
`exchange_after_mismatch` runs it. That starts at TCP, so the server costs three queries,
the same as a zone of one server, which escalates at once. It spends what the first exchange left
of the address, and where no stream is left it does not run. The plan was to escalate on the last
server listed. Review found the gap: a silent last server, or one with no address, left the zone
unresolvable where the one reachable server rewrote the case.

Priming moves on to the next hint, and the forwarding path always escalates. In the walk, silent
servers after the one that mismatched can spend the deadline first. The zone then fails as a silent zone
does, which is the cost of asking every server before the slow sequence.

A server that refuses the OPT record answers FORMERR, and the retry without the record can then
mismatch. Under `Escalate` the sequence runs from there without the record, which is four queries
in the exchange. Review found that the first version never took such a server to TCP, so it was
never marked and failed every time. The sequence itself does not fall back from EDNS. A server
that rewrites the case in its FORMERR fails once, because the TCP queries carry the record as well.
The mark then sends the next query in the caller's case, and that one gets the fallback.

A reply in another case counts against the bound on refused replies, in the walk and in
priming. Without that, a zone of servers that all rewrite the case spent the whole query budget.
Review found it.

The marks live in `CaseMarks`, one table for the server. The server builds it once, hands it to
the forwarding client and to the walk's, and keeps it across a reload. The first version built a
table per client and per revision, so the two modes had two tables and a reload forgot both.
The plan was to move the marks into the per-address table of `05-ns-selection.md`. They stayed
apart, because the client reads them in both modes and only the walk keeps that table. A
mismatch over UDP earns a strike only where the
TCP query that follows it fails. A clean reply over TCP says the datagram was somebody else's,
so it earns nothing. The first version struck every UDP mismatch, and review found that this let
an attacker mark a server with three injected datagrams. The strike is one per exchange with one
address, and the walk asks one address one question once. A flood of mismatching datagrams
inside one exchange earns one strike, because the first one ends it. The table holds 4096
addresses at most.

`read_reply` in `case.rs` is the three-step read, for both transports. It parses the whole
message before it reports a mismatch, so only a reply that parses counts as one. A datagram that
does not parse is `Unparsable`, whatever its case. Review found the first version reporting a
mismatch first, so a broken datagram earned a strike.

The pass after the parse puts the caller's case back into every name that shares a suffix with
the name that went out. It rewrites the longest shared suffix. So a CNAME target such as
`cdn.ExAmPle.com` gets its case back where it shares only the zone with the question. The pass
covers the owners and the names inside NS, CNAME, PTR, MX, SRV, SOA, MINFO and the mailbox types.
A name inside a type this build does not parse stays as the server wrote it.

`exclude_ports` applies to TCP as well as to UDP. A port an operator keeps free, such as a VPN's,
is one this server leaves alone for both. `PortSet` picks from the allowed ports from 1024 up, and
the configuration reader holds the same floor of 4096.

### Comparing a name with its case

`Name` compares case-insensitively and hashes the folded bytes, which is the DNS rule of
[RFC 4343](https://datatracker.ietf.org/doc/html/rfc4343). Every other comparison in this
build wants that. This one does not, so it needs a method of its own:

```rust
impl Name<'_> {
    /// Whether these two names hold the same bytes, case included.
    ///
    /// `PartialEq` is the DNS comparison and folds case (RFC 4343), which is
    /// right everywhere but here. The case is the carrier for
    /// `05-recursive-resolver/04-case-randomization.md`, so this one reads the
    /// bytes.
    pub fn eq_exact(&self, other: &Name<'_>) -> bool;
}
```

Two methods that differ in one fold are a trap, so the doc comment on each names the other.
A test asserts that `eq_exact` refuses a pair that `PartialEq` accepts, which is the whole
difference.

### Writing the case

```rust
/// The same name with the case of every letter chosen at random.
///
/// One bit per letter, in the 0x20 position, for the bytes `A` to `Z` and `a` to
/// `z`. Anything else is copied.
fn randomise_case(name: &Name<'_>, rng: &mut impl Rng) -> Name<'static>;
```

It walks the labels rather than the bytes. A length octet can hold any value from 1 to 63, and 65
is not one of them, so a plain byte loop looks safe. It is not. A length octet inside a name
with an offset pointer, or a future format, turns a wrong flip into a corrupt name.
Walking the labels costs nothing and cannot do that.

The randomness comes from the same generator the identifier uses. Reading the operating
system per query costs a system call, and the strength is the same.

### Where it happens

The outbound name is built in one order. `03-qname-minimization.md` shortens the effective
name, and then this file randomises the case of what is left. So the shortened name and the whole name are both
randomised. The two features do not have to know about each other beyond that order.

Both transports do this. A query that goes out over TCP carries the same
randomised name and gets the same three-step read. That covers both reasons to use it: a
truncated reply, and the case check sending it there. A transport without the check is the
transport an attacker picks.

On the way back, `answers` stops returning a boolean. A case mismatch is not the same event
as a datagram that answers somebody else's query, and the receive loop has to tell them
apart:

```rust
enum Matched {
    /// Every attribute agrees, case included.
    Yes,
    /// Every attribute of RFC 5452 section 9.1 agrees and the case does not.
    /// Either an attacker who guessed the rest, or a server that rewrites it.
    CaseMismatch,
    /// Not a reply to our query. Keep waiting.
    No,
}
```

The difference matters because of what the receive loop does today. A reply that does not
match is discarded and the wait continues, which is right for a spoof. Ending the wait lets
an attacker beat the real answer by being fast rather than right. A case mismatch is
different. It ends this attempt and is reported, because the server is what has to change.

### Reading a reply in the right order

The draft asks for the original name to go back into the reply before the other sections are
read. The reason is the compression pointer. This build's parser resolves a pointer by
reading the bytes it points at. A pointer into the question section is what most servers
write for the owner of the first record.

An earlier draft of this file fixed that up after parsing, by replacing every name equal to
the outbound name. Review took it apart. A record owner can be the label `mail` followed by a
pointer at the randomised suffix, which gives `mail.eXaMPle.CoM`. That name equals no
outbound name, so the pass misses it and the randomised bytes stay.

So the reply is read in three steps, which is the draft's own order:

1. Parse the header and the first question alone. `Header::parse` and `Question::parse` do
   that without touching a section.
2. Apply the tests: the RFC 5452 attributes, and then the case.
3. Where they pass, overwrite the question's name in the buffer with the name that went out
   before its case was randomised. Only then parse the whole message.

Two conditions come with the overwrite. There is exactly one question, which `answers`
already requires. And the question's name is written out rather than compressed, which the
span between the start of the name and the type field says. `Question::parse` accepts a
compressed question name, because `Name::parse` follows a pointer wherever it finds one. No
real server writes one, so a reply whose question name is compressed is treated as not ours.

The overwrite fixes every name a pointer builds, and a pass after parsing fixes the rest. A
server is free to write an owner name out in full, with our randomised case copied into it.
That name reaches the parser as bytes of its own. So the pass rewrites any suffix equal to
the outbound name, in an owner and in the name fields of the record data. An earlier draft of this
file had the pass alone, and then had neither: the first missed a label followed by a pointer,
and the second missed a name written out. Both are needed, and review found each in turn.

The overwrite is one copy of the same length, because case is all that differs.

The name written back is the outbound name before randomisation, and not the effective name.
For a shortened query those are different, which `03-qname-minimization.md` makes so. Writing the
effective name puts a name the server never answered about into the reply.

Nothing breaks without any of this, because every comparison and every hash folds case. It is
the name a client reads that goes wrong. A client that compares the name it asked for with
the name it got back is a client this server confuses.

### A server that does not copy the case

A mismatch is one of two things: an attacker who guessed everything but the case, or a
server that rewrites it. The reply is discarded either way, and the next step is the one that
tells them apart.

That step is TCP, and RFC 5452 section 9.3 is the rule that allows it. An off-path attacker cannot inject a segment into a
connection this server opened. So a case mismatch over TCP is proof that the server rewrote
the case. A mismatch over UDP proves nothing by itself.

So one address is asked at most three times inside one resolution, which is the transmission
bound `resolution.rs` already enforces for RFC 9520 section 3.1:

1. A randomised query over UDP.
2. On a case mismatch, a randomised query over TCP. Fresh identifier, fresh port, fresh case.
3. On a case mismatch there too, the server is marked and the query goes out again over that
   connection without randomisation.

Three transmissions, and the middle one is what earns the mark. An earlier draft of this file
ran three randomised sequences and then an unrandomised one. That is four transmissions to one
address, and the bound in `resolution.rs` refuses the fourth. Review found it.

Where the zone has other servers, the first mismatch moves to the next server instead, and
the sequence above is what the last one walks. A server dropped for a mismatch is dropped for
that sequence rather than for the resolution, so a fresh sequence asks it again.

The mark says this server does not copy the case, and its queries go out unrandomised while
it lasts. A mismatch over TCP marks it at once, because that mismatch is proof. A mismatch
over UDP earns a strike where the TCP query after it fails. Three strikes inside an hour mark it
as well, which covers a server that refuses TCP. A clean reply over TCP earns nothing.

A strike has an identity, or the count means nothing. It is one strike per resolution per
name-server address, whatever the transport was and however many datagrams arrived. An
attacker who floods one resolution with mismatching datagrams earns one strike rather than a
hundred.

The mark expires in an hour. It lives in `CaseMarks`, one table keyed by address for both
modes, and not on the delegation. A delegation holds address record sets that expire and get
replaced whole, and that throws the mark away with them. The plan put the mark in the table of
`05-ns-selection.md`, and in the forwarding mode on the upstream's health record. "What was
built" says why it stayed apart.

The strike count needs a window as well as a number, so the table holds both, and
`05-ns-selection.md` gives the fields.

### What does not trigger any of this

A timeout is not a case mismatch. Neither is SERVFAIL, REFUSED, or a reply that fails one of
the RFC 5452 attributes. Those go to the paths that already handle them, and they never cost
the case.

Review found the first version of this file giving up the case for "a zone that answers
nothing useful". That drops the protection every time a server is slow.

### The order of the two fallbacks

Two features fall back where a zone stops answering, and they have to run in one order.
`03-qname-minimization.md` sends the whole name, and this file gives up the case.

The case goes first, and only for the reason above: a mismatch over TCP proved the server
rewrites it. A zone that times out or fails keeps its randomisation and gets the whole-name
fallback of that other file. So the two never race: one answers a proven case rewrite, and
the other answers a zone that says nothing.

### The attack the fallback opens

An attacker who can get one packet in wants this server to stop randomising. The draft names
the danger and leaves the answer open.

Three rules close it. A UDP mismatch never marks anything by itself, so one injected packet
moves nothing. The step that does mark is a mismatch over TCP, which an off-path attacker
cannot produce. And the strike path needs three separate resolutions, so a flood inside one
resolution counts once.

The counter and the log line matter here as much as the rules. A server that keeps
mismatching is either broken or under attack, and an operator cannot tell which from a
resolver that says nothing.

### Ports an operator wants left alone

RFC 5452 section 9.2 recommends a way to avoid certain ports, and this build has none.
A setting in `node.toml`, because it is about this machine's network rather than about how
the server resolves:

```toml
# node.toml
# exclude_ports = [4500, "8000-8100"]
```

`bind_ephemeral` gains a second path rather than a loop over the kernel's choice. Asking the
kernel and rejecting what it gives is a loop with no bound on how long it takes: an operator
who excludes most of the range makes every try fail. So where the list is not empty, this
server picks the port itself, at random from the allowed set, and binds it. A port already in
use answers with an error, and then it picks again, up to eight times.

The randomness is the same generator the identifier uses, so the port stays unpredictable.
Picking from the allowed set rather than filtering the kernel's choice also keeps the
distribution even, which filtering does not.

Eight tries is enough because of what the other numbers are. This server holds at most 1024
UDP sockets at once, which is the budget in `client.rs`. The allowed set has to leave at least
4096 ports. So at most a quarter of the set is in use. Eight draws all landing on a
busy port then happens about once in 65000 queries. That query gets an error rather than a wrong
port.

An empty list is the default, and then the kernel picks as it does today. So the ordinary
path is unchanged and costs one test of an empty slice.

A range is written as a string and a single port as a number, which is the shape
`manual/configuration.md` already documents for other lists. The whole set is refused where it leaves fewer than 4096
ports. A resolver with 10 source ports has thrown away the protection this file is about. One with
1024 has fewer ports than it has sockets.

### The switch

```toml
# server.toml
# case_randomization = true   # the default
```

On by default. The failure mode is one extra query against a rare
server, once per hour per server. The gain is between 6 and 20 bits on every query. An operator debugging a
strange middlebox turns it off, and the manual says that is what it is for.

It is in `server.toml` rather than `node.toml`, because it is about how this server
resolves. In the forwarding mode it applies as well, since a forwarder copies the question
back like anybody else.

### What this is not

DNS cookies ([RFC 7873](https://datatracker.ietf.org/doc/html/rfc7873)) are the stronger
answer to the same attack. A cookie is 64 bits the server echoes, and it does not depend on
how many letters a name has. `01-wire-format-and-transports/04-edns.md` lists them as
possible hardening for this phase, and no file of this phase owns them yet. This file names
that gap rather than pretending the letters are enough.

Validation is the real answer, and it is phase 07. A signature proves the zone said it,
whatever an attacker sends. The case trick and the ports make the window small until then.

Validation is not affected by any of this. A signature covers the owner name in its
canonical form, which is lower case. The letters on the wire are not part of what is
signed.

## Tasks

- [x] `Name::eq_exact`, with a doc comment on it and on `PartialEq` naming each other, and a
      test that they disagree.
- [x] `randomise_case`, walking the labels rather than the bytes, from the generator the
      identifier already uses.
- [x] The outbound name randomised after `03-qname-minimization.md` shortens it, so one
      order covers both.
- [x] `answers` answering `Matched` rather than a boolean, so the receive loop tells a case
      mismatch from a datagram that answers somebody else. It is `read_reply` answering `Read`,
      which holds the parsed reply as well.
- [x] The three-step read: the header and the question alone, then the tests, then the
      overwrite of the question's name and the parse of the whole message.
- [x] The name written back being the outbound name before its case was randomised, which for
      a shortened query is not the effective name.
- [x] The overwrite refused where the question's name is compressed or where there is not
      exactly one question, so the span it copies over is the whole name.
- [x] The pass after parsing that rewrites any suffix equal to the outbound name, in an owner
      and in the name fields of record data, for the names a server wrote out in full.
- [x] Both transports covered, so a query sent over TCP gets the same read.
- [x] A mismatching server dropped for the rest of the resolution, and the next server asked.
- [x] The three steps per address inside one resolution: randomised over UDP, randomised over
      TCP on a case mismatch, then unrandomised on a mismatch there too. Three transmissions,
      which is what `resolution.rs` already allows.
- [x] A mismatching server dropped for the sequence rather than for the resolution, so a fresh
      sequence asks it again.
- [x] Nothing but a case mismatch reaching any of this. A timeout, a SERVFAIL and a reply that
      fails an RFC 5452 attribute go to the paths that already handle them.
- [x] The mark for a server that does not copy the case. A mismatch over TCP marks it at
      once, because that is proof. A mismatch over UDP earns one strike per resolution per
      address, and three strikes inside an hour mark it as well. The mark expires in an hour.
      It lives in `CaseMarks`, one table for both modes that a reload keeps. It stays apart
      from the per-address table of `05-ns-selection.md`, because the client reads it in both
      modes and only the walk keeps that table.
- [x] `case_randomization` in `server.toml`, on by default, with its row in
      `manual/configuration.md`.
- [x] `exclude_ports` in `node.toml`. Where the list is not empty, the port is picked at
      random from the allowed set and bound, with at most eight tries on a collision. A list
      leaving fewer than 4096 ports is refused. Its row goes in `manual/configuration.md`.
- [x] A counter for mismatches and one for unrandomised retries, and a warning line naming
      the server and the name.
- [x] `manual/troubleshooting.md` gains the mismatch: what the line means, that it is an
      attack or a middlebox, and which setting turns the feature off.
- [x] `docs/00-project/03-rfc-index.md`: RFC 5452 and RFC 4343 move off `planned` for the
      part this delivers, and the draft's row gets the same treatment with its status as a
      draft written beside it.
- [x] `docs/05-recursive-resolver/00-phase.md` says that DNS cookies are unowned, so the gap
      is visible in the phase rather than only here.

## Testing

**The two comparisons, as a unit test.**

- **`eq_exact` refuses what `PartialEq` accepts.** `WwW.eXamPLe.CoM` against
  `www.example.com`: equal as names, different bytes.
- **`eq_exact` accepts an identical pair**, including one built by
  `randomise_case` and copied.

**The randomiser.**

- **The name is the same name.** The result equals the input under `PartialEq` for a name
  with letters in it, over a hundred runs, so no run produces a different name.
- **A label of digits comes back unchanged.** In `192.in-addr.arpa` the first label has no
  letter to flip, and the two after it do.
- **The label structure survives.** The result has the same number of labels, each of the
  same length, as the input. A length octet is never a letter, and this is the assertion that
  says a byte loop did not treat one as a letter anyway.
- **The distribution is not one value.** A hundred runs over one name produce more than one
  result. One run can come back identical by chance, which is why the count is a hundred
  rather than one.

**The walk, against the namespace fixture.**

- **Every query carries a mixed case, and every reply is checked.** The fixture echoes the
  question, so resolution succeeds.
- **A fixture server that lower-cases the question is not believed.** The reply is
  discarded, the next server answers, and the name resolves.
- **A datagram that answers another query does not end the wait**, and the real reply after
  it is accepted. That is the difference between the two outcomes of `Matched`.
- **An owner built from a label and a pointer comes back in the right case.** The fixture
  compresses the owner into the question, and the cached name is the one this server sent.
- **An owner written out in full comes back in the right case too.** The fixture writes the
  randomised name into the owner rather than pointing at it, which is what the pass after
  parsing is for.
- **A name inside record data is rewritten as well**, which the fixture proves with a CNAME
  target written out in full.
- **A reply whose question name is compressed is not ours**, so the overwrite never runs on a
  span that is not the whole name.
- **A query over TCP is read the same way.** The fixture truncates the first reply, and the
  case check runs on the TCP answer.
- **A zone with one server that lower-cases costs three transmissions.** Randomised over UDP,
  randomised over TCP, then unrandomised, and the name resolves.
- **A mismatch over TCP marks the server at once**, and the next resolution sends it an
  unrandomised query without spending a retry.
- **A timeout never costs the case.** A server that answers nothing keeps its randomisation,
  and the whole-name fallback of the other file is what runs.
- **A dropped server is asked again by the next sequence**, rather than being out for the
  resolution.
- **Three resolutions with a strike each mark the server.** The fourth sends an unrandomised
  query first, so there is no extra round trip.
- **A hundred mismatching datagrams inside one resolution earn one strike.** The mark does
  not stick, which is the forced-fallback attack failing.
- **One mismatch marks nothing.** The next resolution randomises again.
- **The mark expires.** After an hour the queries are randomised again.
- **No randomised case reaches the cache.** After a resolution against a server that
  compresses the owner into the question, the cached name is the effective name and the
  answer to the client carries the case the client used.
- **Randomisation off sends one case**, which is one test that the setting is read.

**The ports.**

- **A picked port is inside the allowed set.** The bind path is called directly with a set
  that allows one narrow range, a thousand times, and every port lands inside it.
- **A port already in use is retried.** The test holds one port open, allows that port and
  one other, and asserts the bind lands on the other.
- **A list leaving fewer than 4096 ports is refused** by the configuration reader, which is a
  test of the reader rather than of the socket. 4096 is four times the socket budget.
- **An empty list leaves the kernel to pick**, which the test proves by binding with no list
  and asserting the port is inside the kernel's ephemeral range.

**By hand, against a running server.**

```bash
sudo tcpdump -ni any -s0 'port 53' &
dig @127.0.0.1 -p 5300 www.example.com A
# The outgoing question holds a mixed case. The answer to dig holds the case dig sent.
```

## References

- [RFC 5452](https://datatracker.ietf.org/doc/html/rfc5452) - the matching rules in section
  9.1, the identifier and the ports in 9.2, the bailiwick note in 6, and TCP after a
  suspected forgery in 9.3.
- [draft-vixie-dnsext-dns0x20](https://datatracker.ietf.org/doc/html/draft-vixie-dnsext-dns0x20-00)
  \- the encoding, the mismatch handling, and the warning about a weaker fallback. Expired in
  2008 and never adopted.
- [RFC 4343](https://datatracker.ietf.org/doc/html/rfc4343) - why every other comparison in
  this build folds case.
- [RFC 7873](https://datatracker.ietf.org/doc/html/rfc7873) - DNS cookies, which are the
  stronger answer and belong to nobody yet.
- `01-iterative-resolution.md` - the walk, and the bailiwick rule RFC 5452 section 6 asks
  for.
- `03-qname-minimization.md` - the other feature that writes the outbound name.
- `05-ns-selection.md` - the per-server record this file starts and that file owns.
- `09-outbound-network.md` - several source addresses, used unpredictably.
- `02-forwarder-and-cache/01-upstream-client.md` - the socket per query and the identifier,
  both already built.
