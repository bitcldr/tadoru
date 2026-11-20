# Iterative resolution

Tracked in [#46](https://github.com/bitcldr/tadoru/issues/46).

## What

The server answers a question by asking the servers that hold the name. It starts at the
root and reads the delegation it gets back. Then it asks the servers that delegation
names. It repeats until a server answers for the name itself. This walk is the resolution
algorithm of [RFC 1034](https://datatracker.ietf.org/doc/html/rfc1034) section 4.3.2, and
this file builds the state machine that runs it.

Today the server forwards. It hands the whole question to a resolver somebody else runs
and passes the answer back. That code stays, because forwarding is the recommended mode
until phase 07 validation lands (ADR-009). The two live side by side, and one setting
picks between them.

A walk is a loop over four states. The server knows a set of name servers for some zone
above the name. It asks one of them. The reply is an answer, a referral to a zone further
down, an alias to follow, or nothing useful. A referral replaces the set and the loop goes
again, one zone cut deeper each time.

## Why

Three reasons, and the first is the one that matters to whoever runs this.

A forwarder sees every question this network asks. It also decides what each name means.
An operator who runs their own resolver for privacy and then forwards to a public one moves
the problem rather than solving it. A server that walks from the root asks each zone's own
servers, and no single party sees the whole picture.

DNSSEC ([DNS Security Extensions](https://datatracker.ietf.org/doc/html/rfc4033))
validation needs the walk. A proof runs from the root down through each delegation. The
records that carry it are the DS and DNSKEY records at each zone cut. A forwarded answer
arrives with no way to say which zone produced it, so the chain cannot be rebuilt from it.
Phase 07 adds that step, and it needs this file's output.

A forwarder is also one point of failure and one point of policy. It goes down, or it
filters, or it lies, and every name on this network follows.

The honest statement goes the other way as well. Until phase 07 lands, iteration trades trust in one
resolver for trust in every network path to every name server. That is why
the mode is off by default and why `manual/configuration.md` says so beside the setting.

## Spec

The rules below are the ones this file implements. Each is written out, so nobody needs
to open the document to start.

### The algorithm

RFC 1034 section 4.3.2 gives four steps. This file follows them in the same order.

1. Answer from local data where there is any. A zone this server holds answers first, and
   the cache answers next (`04-blocking-and-first-deploy/11-first-deploy-safety.md` owns
   the zone half of that order).
2. Find the best servers to ask. That is the name servers of the closest zone at or above
   the current name that this server knows about. With nothing else known, it is the root.
3. Send the question to those servers until one replies.
4. Read the reply and act on what it is.

Step 4 has six outcomes. An answer ends the walk. A denial ends it as well. It is an answer of its own kind,
because it needs a lifetime and a proof that an answer does not. A DNAME that rewrites the name
past 255 octets ends it with YXDOMAIN.
A referral replaces the server set and sends the walk back to step 3, one zone deeper. An
alias restarts the algorithm at another name and keeps the records already collected.
Anything else says nothing about the name, so the next server in the set gets the
question.

The name the walk works on is not always the name the client asked for. An alias replaces
it. This file calls that the effective name, and every rule below reads the effective name
rather than the original one. `03-qname-minimization.md` adds a third name, which is the
shorter one sent to a server on the way down. The three stay separate from the start.

### Reading one reply

The reply is classified in one order, and the order is the rule. Reading these tests in
another order is how a resolver either loops or accepts a lie.

**The answer section first, for an alias.** A CNAME
([canonical name](https://datatracker.ietf.org/doc/html/rfc1034)) at the effective name
comes before everything else. A server can send an alias and then a referral for its
target in one message. A resolver that tests for a referral first reads that message as a
delegation of the original name.

Three rules come with the alias. A question for a CNAME record is answered with the CNAME
rather than followed. The alias is what the client asked for (RFC 1034 section 4.3.2
step 3a). The same holds for an ANY question. The alias counts only with AA set,
since a referral can carry a CNAME in its answer section to send the walk elsewhere.

The alias is then collected, and the effective name becomes the target. Records for that
new name in the same message are taken only where the answering zone's apex is an ancestor
of it. A server authoritative for the alias is not authoritative for its target. So
anything else needs a new query, and the walk starts it from the closest known delegation.

A server can also stop at an alias inside its own zone, and send the alias alone: no record of the target, no SOA and
no referral. RFC 2308 section 2.2 allows the reading of that reply as a NODATA of the target. The walk does not read it
so. It asks for the target from the closest known delegation, as RFC 1034 section 5.3.3 has a resolver do, and as it
does for a target outside the zone. This is a policy, and it has a cost: one more walk down for each alias that a reply
leaves open, inside the bounds on aliases and on queries. The reason is that nothing in such a reply proves that the
target holds nothing. A signed zone sends no proof with it, so the NODATA was Bogus and the client got SERVFAIL. The
servers of `cloud.microsoft` answer `outlook.cloud.microsoft` this way. Only an SOA after the chain makes a NOERROR
reply a NODATA of the target, and only an SOA that the denial keeps: the SOA of the zone asked or of a zone below it,
at or above the target. An SOA of a parent or of another zone does not, and neither does an NSEC or NSEC3 without an
SOA. An NSEC beside an alias can be the proof of the wildcard that made the alias.

A reply that holds an alias that does not lead from the name asked, with no SOA, says nothing either. A server that
repeats the alias that sent the walk to the target sends that. The walk asks the next server of the zone. A shortened
query keeps the older reading of such a reply, a NODATA that stops the shortening, so the walk asks the whole name
rather than giving up on the zone. What an operator sees of such a reply does not change: the step of the path reads
NODATA, as before. The probes that decide whether a negative trust anchor goes walk with the older reading too, so they
read such a reply as a NODATA of the name and judge it, as before.

The restart has a limit that is older than it. A walk with shortened names asks the same shortened names again at each
restart into one zone, where it has no cache to answer them. A walk that validates does not read that cache, and a
probe has none. Each address takes three queries of one question in one resolution, so the third restart into a zone
can find the address spent, and the walk ends before the bound on aliases. A walk with a cache that it reads goes on
to that bound. The test `without_a_cache_the_allowance_ends_the_third_restart` holds the limit as it stands.

A chain can end in a denial inside the same reply. A server answers `a CNAME b` and then
NXDOMAIN, and that response code is about `b` rather than about `a`
(RFC 2308 section 2.1). So the denial test runs against the new effective name, under the
same bailiwick rule. The outcome is a denial of the target, with the alias collected.
Reading that reply as a restart throws the denial away and asks again for a name already
denied.

**Then the answer, for records of the type asked for.** Records at the effective name of
the type asked for are the answer. An ANY question takes every type at that name. The AA
(authoritative answer) bit says the server owns the zone, and only an answer with AA set
ends the walk. An answer without it is a server talking about a zone it does not hold.

**Then a denial.** NXDOMAIN says the name does not exist. NOERROR with no answer records
and a SOA record in the authority section is NODATA
([RFC 2308](https://datatracker.ietf.org/doc/html/rfc2308) section 2.2). The name exists
and holds nothing of this type. Both are answers, and both need AA set. A NOERROR reply with no record of the type
asked, no alias in its answer section, no SOA and no NS set is a NODATA too (RFC 2308 section 2.2, type 3). Records of
another type at the name do not change that.

The outcome carries the denied name, which kind it is, the zone that said it, and the SOA.
The SOA is what gives the lifetime, so a denial that arrives without one answers the
client and is not cached (RFC 2308 section 5). That is a server sending less than the
document asks for, and the answer is still true.

**Then a referral.** NS records in the authority section, no SOA, and nothing of the type
asked for. The owner of those NS records is the apex of the child zone. The AA bit does not
decide it. A referral has AA clear, but a server that sets AA on one is common enough to meet.
RFC 2308 section 2.2 reads an NS set with no SOA as a referral either way. Reading such a
reply as NODATA denies a name that exists. Review found the first reader doing that.

**Anything left says nothing.** A failure code, an empty message, a reply to another
question, or a referral that breaks a rule below. The walk asks the next server.

The SOA is what separates NODATA from a referral, which is why the denial test runs first.
A message with both is a server contradicting itself, and the denial is the safer reading.

### Rules a referral must pass

A referral moves the walk, so a hostile one moves it somewhere the attacker chose. Five
rules, and every one of them refuses a real attack.

**One NS set, of class IN.** The authority section holds one NS record set at one owner.
Records at two owners are two delegations in one message, which no zone produces. Every
record the walk reads has to be class IN. A record of another class is not part of this
namespace, and no test below looks at its class again.

The OPT record is the exception, and it is not a record about a name. Its class field
carries the payload size the sender accepts
([RFC 6891](https://datatracker.ietf.org/doc/html/rfc6891) section 6.1.2), so a class test
over it means nothing. The walk reads it through the EDNS half of the message and never as
data.

**The child apex is a strict subdomain of the zone just asked.** A referral that names the
same zone again is a loop. One that names a zone above is a step backwards. Both are
refused, and the server that sent it is treated as having said nothing.

**The child apex is an ancestor of the effective name.** The name itself counts as one. A
referral sideways names a zone the effective name is not inside. That is an answer about somebody
else's namespace. This test reads the effective name, so an alias followed earlier moves
it.

**Glue is kept for the named servers alone.** An address record in a referral is kept under two
conditions. Its owner is one of the NS targets of that same set. And that owner is at or
below the zone of the server that sent the referral. The first condition refuses an address for
a name nobody delegated to. The second is the bailiwick rule. A server of the parent can say
what it likes about a name in the parent. Its word on an address there costs nothing new. An
address for a name outside the parent is another zone's data, so the parent does not get to
assert it.

So sibling glue is kept. That is an address for a server outside the child zone and inside the
parent, which RFC 9471 section 2.2 names. The first build kept glue under the child apex alone,
as this file first said. A live run then found `com` unreachable. The root's referral to `com`
names `a.gtld-servers.net`, and the zone `gtld-servers.net` is served from `nstld.com`, which is
back inside `com`. Only the root's glue breaks that circle. Unbound draws the same line with its
`harden-glue` setting.

**A name server named outside the parent zone is used by name.** Its address is resolved
separately. That costs one resolution and refuses the classic poisoning trick. There a server
answers with an address for a name it has no business answering for.

[RFC 9471](https://datatracker.ietf.org/doc/html/rfc9471) section 3 requires a referral to
carry glue for every name server whose name is inside the child zone. A referral that
names such a server and carries no address for it is broken. The address lives in the zone
the referral leads to, so nothing else supplies it. The walk treats it as one name server
it cannot use rather than as a failure, because another server in the set can answer.

A name server whose own name is an alias is unusable. RFC 2181 section 10.3 says an NS
record must point at a name with address records, and a CNAME there has no defined
meaning. The walk drops that server rather than following the alias.

A delegation whose every address expired is dropped rather than repaired. The addresses of
a name server inside the child zone can only come from that zone, and reaching that zone
needs an address. So the walk goes back to the parent, which answers with a fresh referral
and fresh glue. The parent is one step up the same store, and the root is the last stop.

### What gets cached, and from where

[RFC 2181](https://datatracker.ietf.org/doc/html/rfc2181) section 5.4.1 ranks data by how
far it can be trusted. Data from the answer section of an authoritative reply ranks highest.
Data from the authority section of such a reply is next. Additional data, which is where
glue arrives, ranks below both. The document says a resolver must never let low-ranked data
replace higher-ranked data.

This build keeps the rule in two halves, and each half is a different mechanism.

The first half is structural. A referral's NS set and the glue with it go in a store of
their own inside `resolver`. The answer cache never holds either. So a client's question
can never be answered out of glue, because no code path runs from one to the other.

The second half is a rank on every set in that store. A set of a lower rank never replaces
one of a higher rank, and the walk reads the highest rank it holds.

Four ranks, and the middle two are the pair the document leaves together. An NS set in the
authority section of an authoritative reply arrives two ways. The zone itself sends it,
about itself, in a reply for a name it owns. Or the parent sends it, as a referral. Both are
authority-section data, and they are not equally good: only the first is the zone speaking
about its own servers. Review found the two collapsed into one rank, where a later referral
overwrote the better copy.

So an authoritative reply's own NS set is stored at the `Zone` rank rather than dropped. A
zone's answer for one name therefore improves the delegation for every later name in it. A
question for the zone's own NS records is answered in the answer section, and that set is stored
at the `Answer` rank. Only the set owned by the zone asked is read, because the store checks
each set against the zone whose server sent it.

Each side keeps whole record sets with their own lifetimes rather than a flattened list of
addresses. A referral's NS set and each glue set expire on their own clocks, and mixing
them into one lifetime throws away the shorter one.

### Aliases

A CNAME answer for a question of another type restarts the algorithm at the target. The
records seen so far stay in the answer. So the client gets the same chain one server gives
it (RFC 1034 section 4.3.2 step 4a).

A DNAME ([redirection for a subtree](https://datatracker.ietf.org/doc/html/rfc6672))
rewrites the effective name. Three rules come with it. The rewrite applies to a name
strictly below the DNAME owner and never to the owner itself (RFC 6672 section 2.3). The
result can pass 255 octets, and then the answer is YXDOMAIN rather than a longer name
(section 2.2). The DNAME record stays in the answer. The CNAME beside
it stays as well. Where the server sent none, this server makes it, because a recursive
server synthesizes it for its clients (RFC 6672 section 3.4). The CNAME it makes carries the
DNAME's time to live (section 3.1).

Both kinds of alias spend from one restart count. A chain that alternates between them is
still one chain.

### Where a denial reaches

[RFC 8020](https://datatracker.ietf.org/doc/html/rfc8020) says NXDOMAIN for a name means
no name below it exists either. So the walk stops rather than trying a longer name, and
the cache can answer a longer name from that denial.

Two limits come with it. The denial has to arrive with AA set from a server of the zone
that holds the name, because only that zone can say it. The reach starts at the denied name,
and not at the apex of the zone that said it. And it reaches down only as far as
the next zone cut or DNAME the walk knows about. Below a cut a different zone answers, and
the parent never spoke for it.

### Bounds

Nothing in the documents gives a number, and every document says there has to be one.
[RFC 9520](https://datatracker.ietf.org/doc/html/rfc9520) section 3 requires a resolver to
bound the queries one resolution sends and to remember a failure rather than repeat it.
The numbers this build uses are in the Design section, with the reason for each.

One rule about remembering. A failure the network caused is cached. A failure this server
caused is not. A spent budget, a deadline the client's own timeout ended, or a refusal
made because the resolver is at capacity says nothing about the name. Caching one of those
denies a name that works.

### Class

IN ([internet](https://datatracker.ietf.org/doc/html/rfc1035)) only. A question of another
class is refused before it reaches the walk, which is what the server does today. Inside
the walk, every record read from a reply is tested as well. A reply is not a question, so
nothing else looks at its class.

## Design

Crate `resolver`, which already owns asking somebody else a question. Its description
changes with this work: it stops being only a forwarder.

### The modules

Five new files, each with one job.

`step.rs` holds the reader, which is the part with no IO in it. It takes a reply, what went
out, and the moment the reply arrived. What went out is one value, because it is four facts: the
name, the type, the zone just asked, and which of the two kinds of query it was. It says what
the reply is:

```rust
pub struct Asked<'a> {
    /// The name that went out, which is the outbound name for a shortened query.
    pub name: &'a Name<'a>,
    pub qtype: RecordType,
    /// The apex of the zone whose server was asked.
    pub zone: &'a Name<'a>,
    pub query: Query,
}

pub enum Query { Whole, Shortened }

pub enum Step {
    /// A server answered for the name, with AA set. The aliases this reply led
    /// through come first, then the records of the type asked for.
    Answered { records: Vec<Record<'static>> },
    /// A zone further down, with the glue that survived the rules.
    Referred(Delegation),
    /// Follow this name and start again, keeping the records collected so far.
    Restart { effective: Name<'static>, records: Vec<Record<'static>> },
    /// The name does not exist, or holds nothing of this type. The aliases that
    /// led to it stay, because a chain can end in a denial inside one reply.
    Denied { denial: Denial, records: Vec<Record<'static>> },
    /// The reply says the walk can stop shortening the name and ask the real
    /// question. Only a shortened query gets this (`03-qname-minimization.md`),
    /// and it carries what the reply said, which the walk stores.
    StopShortening(Intermediate),
    /// A DNAME rewrites the name past 255 octets. The walk answers YXDOMAIN, with the
    /// DNAME and the aliases that led to it (RFC 6672 section 2.2).
    TooLong { records: Vec<Record<'static>> },
    /// This server said nothing about the name. Ask the next one.
    Useless(Useless),
}

pub struct Denial {
    /// The name the denial is about, which is the end of the chain this reply led
    /// through. For a shortened query that is the outbound name. The reach of an
    /// NXDOMAIN starts here.
    pub name: Name<'static>,
    pub kind: DenialKind,
    /// `None` where the server sent no SOA. Then the client gets the answer and
    /// the cache gets nothing (RFC 2308 section 5).
    pub soa: Option<RecordSet>,
}

pub enum DenialKind { NoName, NoData }

/// What a reply to a shortened query said about the outbound name.
pub enum Intermediate {
    /// An alias of it, or records of the fixed type.
    Records(Vec<Record<'static>>),
    /// It holds nothing of the fixed type, which is no reason to stop the walk.
    NoData(Denial),
}
```

Five things changed from the plan while this was built. `Answered` and `Denied` carry the
records the reply adds to the client's answer. An alias inside one reply is part of that
answer, and the plan left nowhere to put it. `now` is an argument, because a referral's
sets die on their own clocks and the reader has no clock of its own. And the reader tests the
question section again. The reader is the one place every reply passes, and a fuzz target
feeds it messages no exchange checked.

`Denial` lost its `apex`. The zone that said a denial is the owner of its SOA, and without an
SOA nothing in the reply names it. The plan filled that gap with the zone asked. That is where the walk sent the question,
rather than the zone that answered, and one server can hold a zone below it. The reach of RFC 8020 starts at the denied name in any case. Review found both.

`StopShortening` carries what the reply said about the outbound name, because
`03-qname-minimization.md` stores it. A NODATA at a shortened name is one of those replies
rather than a denial. It proves the zone asked holds that name, so there is no cut there. RFC 9156 section 3 has
the walk ask the real question next. Read as a denial, it ended the
walk with an answer about a name the client never asked about. Review found that as well.

The AA bit splits the reader in two before anything else. An alias, an answer and a denial count only with AA set. So a CNAME in the answer section
of a referral sends the walk nowhere.
A referral is read on both sides. With AA set, an NS set and no SOA is a referral. With an SOA beside it, the same NS set is
part of a NODATA (RFC 2308 section 2.2).

An NXDOMAIN beside a record at the denied name contradicts itself and says nothing. A record of any type counts, an alias included. So does an SOA or an NS set owned by that
name in the authority section. An alias that a question for the alias did not follow counts as well. The server did not
follow it either (RFC 1034 section 4.3.2 step 3a). Review found
each of these on its own round. A response code other than NOERROR and
NXDOMAIN says nothing, whatever the sections hold.

A chain of aliases inside one reply is followed while each target is inside the zone asked.
It stops at 12 aliases, which is the walk's own bound on alias restarts. The walk counts the
aliases the reader collects against that bound. Two aliases of one name with two targets,
or a chain that comes back to a name, is `Useless::BrokenChain` rather than a guess.

Before the reader keeps anything, the walk reads the reply as it arrived with
`alias_chain::AliasWalk`, the walk the cache and the pipeline read too. A name the chain reaches
that is an alias and owns other data, of any type and not only the type asked for, is a reply
the rules refuse, and so are two links at one name. The reader would keep the alias and drop the
rest, so the walk would store and serve one of two answers that the server sent. Such a reply
counts in `dns_unwalkable_answers_total`, and the next server of the zone is asked. Where every
server is asked and none answers usefully, a zone where one sent such a reply fails with
`IterationError::Unwalkable`, a failure of the network that is cached as `Unresolvable` is. A
chain past the bound inside one reply is not refused here: the walk follows it from where it
stops. Found by review (`04-blocking-and-first-deploy/08-cname-cloaking.md`).

The check reads the names the reader reads, with `AliasWalk::in_zone`. A DNAME owned above the zone
asked is no link. A target outside the zone is the last name read, because the walk asks for it
again where it lives. A question for every type stops at an ordinary CNAME, and a shortened query
at its first name. It holds the reader's bound of 12 aliases in one reply, and the forwarder's
bound of 16 does not apply. It reads every response code that is not a failure code, and it has no side
effect, so three more readers share it. The hedge calls such a reply no answer, so it wins no race
against a clean one. The probe of a negative trust anchor gives it no state, however well its sets
are signed. And priming refuses a hint whose reply to a question of its DNSSEC chase is such a
reply, and asks the next hint. The first version ran in the loop of the zone's servers alone, and
read names the reader never read. Found by review.

A DNAME is read before a CNAME at each name of the chain, because a name below a DNAME exists
only through it. The reader rewrites the name with `Name::rewritten`, which `dns-proto` holds so
that the pipeline's answer scrub reads the same arithmetic. It puts the DNAME and the CNAME it
implies in the answer, and it makes that CNAME where the server sent none. A CNAME the server
sent has to be the one the DNAME implies, and a reply where the two disagree is
`Useless::BrokenChain`. So is a DNAME whose payload is more than one name. A rewrite past 255
octets is `Step::TooLong`, which the walk answers as YXDOMAIN with the DNAME in the answer. The
rewritten name is followed in the same reply where it is inside the zone asked, and restarted
from the store where it is not. A DNAME and its CNAME spend one alias of the bound, so a chain
that alternates between the two kinds is still one chain. `Step::read` answers with a `Reading`,
which holds the step and the count of aliases it followed, and the walk charges that count. The
first version counted CNAME records afterwards. That missed an ANY question led through a DNAME,
and a rewrite that overflowed, because neither leaves a CNAME to count. Review found it.

The type does not stop a DNAME, because a server substitutes the name before it looks for the
type (RFC 6672 section 3.2). So an ANY question follows a DNAME, although it stops at a CNAME. A
CNAME question stops at the CNAME the DNAME implies, because that is what it asks for. A reply
with the YXDOMAIN code is an answer only beside a DNAME that overflows, and a failure otherwise.
The names a chain passed through are the owners of its CNAME records, and a DNAME's owner is not
one of them. Review found each of these.

The first version of the reader answered a bare DNAME with `Useless::Rewritten`, because reading
it as NODATA denies a name that exists. That variant is gone. A DNAME in a reply to a shortened
query answers `StopShortening` with the DNAME alone, and `03-qname-minimization.md` owns
the restart that follows. A DNAME that overflows answers YXDOMAIN for a shortened query as well,
because the client's longer name overflows too.

A name server whose own name is an alias is dropped where the reply itself shows the alias.
The rest of that rule belongs to the address lookup below, because that lookup is where the
alias turns up otherwise.

`Useless` names the reason, because an operator reading a log line needs to know whether a
server sent a sideways referral or failed to answer. `Step::read` takes borrowed data and
returns a value, and it touches no socket and no store. So every rule in the Spec section is
a unit test with a hand-written message.

The kind of query changes two of the rules, and `03-qname-minimization.md` is why. A query
that carries the whole name gets the rules above. A query that carries a shortened name is
asking whether a zone cut is there. So an alias or a positive answer at that shortened name
means "stop shortening" rather than "restart" or "done". A reader that read the two alike
restarts the walk at an alias belonging to a name the client never asked about.

`delegation.rs` holds what the walk learns about the namespace. Its constructor is crate-private, and it answers `None` for parts that do not describe one
delegation. Three shapes are refused. An NS set owned by another name than the apex is one. An address set for a server the NS set does not name is another. A set of a class other than
IN is the third. The
reader and the store are the two callers, and a shape the reader refuses cannot be built
another way. Review found the first constructor taking any three parts.

```rust
pub struct Delegation {
    /// The apex of the zone these servers answer for.
    apex: Name<'static>,
    /// The NS set, with its own lifetime and its own rank.
    servers: Known<RecordSet>,
    /// Addresses known for those names, one set per name and type. Each carries
    /// its own lifetime and its own rank, because the NS set can come from the
    /// parent while an address came from the zone itself.
    addresses: Vec<Known<RecordSet>>,
    /// What is known about signing at this cut.
    signer: Signer,
}

/// One record set, with how far it is trusted and when it dies.
struct Known<T> {
    value: T,
    expires_at: Instant,
    source: Source,
}

/// How far a record set can be trusted, which is the ranking of RFC 2181
/// section 5.4.1. A set of a lower rank never replaces one of a higher rank.
///
/// Ordered, so the comparison is the derive rather than a table.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Source {
    /// Everything else a reply carries: glue, and the addresses of a priming
    /// response. Never served to a client.
    Additional,
    /// The authority section of a reply from the parent zone, which is a
    /// referral's NS set.
    Parent,
    /// The authority section of a reply from the zone the set is about. The zone
    /// naming its own servers.
    Zone,
    /// The answer section of a reply with AA set. The zone speaking about a name
    /// it owns, which is the highest there is.
    Answer,
}

/// What this cut says about DNSSEC. Every value is `Unknown` in this phase, and
/// phase 07 produces the other two (ADR-009).
enum Signer {
    /// Nobody looked yet.
    Unknown,
    /// The parent published DS records, with the signature over them.
    Signed { ds: RecordSet, signature: RecordSet },
    /// The parent proved there are no DS records, and this is that proof.
    ///
    /// A vector rather than one set. A proof can need an NSEC3 record, its
    /// signature, and a second pair for an opt-out span, so one record set
    /// cannot hold it. Phase 07 owns the shape, and this phase stores none.
    Unsigned { proof: Vec<RecordSet> },
}
```

`Signer` is a closed enum rather than an optional record set, because "there are no DS
records" and "nobody looked" are different facts. A validator has to tell them apart, and
an option cannot hold the proof that goes with the first one.

`delegations.rs` holds the store, which is a bounded map from an apex to its `Delegation`.
It takes the shard-and-evict shape the answer cache uses, with a byte bound of its own. Its one
interesting method answers the question step 2 asks:

```rust
/// The deepest zone at or above this name whose servers are known, for a
/// question of this type.
pub fn closest(&self, name: &Name<'_>, qtype: RecordType, now: Instant)
    -> Option<Delegation>;
```

The question type is a parameter because of one record type. A DS record lives in the parent zone
([RFC 4035](https://datatracker.ietf.org/doc/html/rfc4035) section 3.1.4.1). So a DS
question at `example.com` goes to the servers of `com` rather than to the servers of
`example.com`. Phase 07 asks those questions, and the rule belongs here because it
decides which server the walk picks.

What was built answers with a copy, with every dead address set left out, and it passes over a
delegation nobody can use. A dead NS set is one. A delegation whose servers are all inside the zone, with no live address among them, is the
other. Such an address can only come from the zone, and reaching the zone needs one. So the walk goes back to the parent for a fresh referral.
A server named outside the zone is resolved by name, so a delegation that names one stays usable
with no address at all. `02-root-priming.md` reads the root the same way, and every name is inside
the root.

`insert` takes the zone whose server sent the reply, and it checks each set against that zone.
A referral comes from a zone strictly above the apex. A zone's own NS set, at the `Zone` rank or
from an answer, comes from that zone. Every address is at or below the zone that sent the reply, whatever its rank. For a referral
that zone is the parent, so sibling glue passes. An address for a server outside that zone is data
about another zone's name, and the zone that sent the reply does not hold it. Review found the first version letting an
answer-ranked address through for any name. The reader holds the same rules, and review asked for them at the store as well. A caller that
passes one zone's reply as another's is then refused rather than trusted.

`keep_address` is the one way such an address gets in. A walk that looked up a server named
outside the zone keeps what it found in that zone's delegation, at the `Answer` rank. The check is
against the zone that answered the lookup, rather than the zone the server serves. The address
has to be owned by a name inside the zone that answered, with AA set. And the NS set has to name
the server. So the zone at the apex cannot plant an address for its own server's name.
Without it, every walk into a zone with no glue looked the server up again.

`insert` then merges what the reply taught into what the store holds, one set at a time, by the
ranking rule. A set of a lower rank never replaces one of a higher rank. A set of the same rank replaces the
one held, and a dead set is replaced by anything. An address for a server that the resulting
NS set no longer names goes.

The store refuses a delegation rather than cutting it. Which part to keep is otherwise the
order the sender chose. Three bounds do the refusing:

| Bound                    | Value  | Why |
| ------------------------ | ------ | --- |
| Servers per delegation   | 20     | The root names 13, and no top-level domain names more. Each server past that is an address lookup the walk can be made to spend |
| Addresses per server     | 16     | One or two per family is normal, and sixteen leaves room for an anycast operator. It stops one server becoming two hundred addresses tried in turn |
| Bytes                    | 8 MiB  | One server with its glue costs about 600 bytes, so this holds more than ten thousand zones |

The counts are tested again after the merge, because two referrals inside them can merge into
one past them. A delegation holds one address set per name and type. A set split in two carries its owner
twice, and splitting is how a delegation inside the counts grows past its size. The largest delegation the counts allow costs about 54 kibibytes, and a test builds
it. A shard never has less than 512 kibibytes, so it holds eight of the largest. No delegation the
counts accept is refused for its size. The budget is a constant for now. Making it a setting
is a row in `manual/configuration.md` and belongs with the `resolution` setting below.

Eviction takes a sample of eight, the same as the answer cache. A delegation nobody can use goes
first, then the one used least often, then the deepest, then the least recently used. The count
of uses comes first because of what a flood looks like here. A hostile zone can answer every name a client asks about with a referral to a new zone below
it. That fills the store with deep zones, each used once. The top of the tree is used by every walk that does not start below it. Under such a flood, it
is still not the most recent use in the shard. The answer cache's own flood test showed recency alone losing that way. The first version put
depth first, on the argument that a flood cannot make its zones shallow. Review was right that a
flood at depth two then ties with `example.com` and wins on recency. So depth is the tie-break
between two zones used as often, and the count saturates rather than wraps.

Three more rules came out of review. A dead delegation that a new one replaces starts its count
again, because the uses belong to what died. The zone an insert stores is never the one that insert evicts. The walk is about to ask it, and
it has no uses yet. And a shard over its budget in empty buckets gives them back rather than evicting zones. A map
keeps its buckets after its entries leave.

A shard accounts for the spare room of its tables as well as for its entries, which review found
missing. And the shard count falls where the budget cannot give each shard the smallest share. A budget
of 8 mebibytes over 32 shards then spends 8 rather than 16.

`walk.rs` holds the state of one resolution, which is the part that changes:

```rust
/// What one question has spent, and what it is in the middle of. Shared with
/// every nested address lookup, so no nesting multiplies the work.
pub struct Walk {
    limits: Limits,
    spent: Spent,
    /// Names whose addresses this resolution is already resolving, so a cycle
    /// between two zones ends.
    resolving: Vec<Name<'static>>,
    /// Which address was asked which whole question, for the rule of one first
    /// exchange per address and question.
    sent: Vec<Sent>,
    /// What each address may still receive for each question, by transport
    /// (RFC 9520 section 3.1). A shortened query spends from it too.
    allowances: Vec<(Sent, Allowance)>,
    /// The queries of the resolution, counted before each one leaves by every
    /// exchange of it, and given back where one never left.
    budget: Budget,
}

/// The records collected across alias restarts, for one question.
///
/// Not in `Walk`, and that is the point. A nested lookup meets aliases of its
/// own on the way to an address, and those records belong to nobody's answer.
/// Sharing one collection leaks them into what the client reads.
struct Collected(Vec<Record<'static>>);
```

`Walk` holds its own copy of the limits, because `02-root-priming.md` and `05-ns-selection.md`
borrow it and ask it for a permit. A permit is taken before each exchange, and each query of the
exchange spends from the budget of the walk as it leaves. `Walk` is public for those two files,
and `Collected` stays inside the crate.

`iterate.rs` holds the driver. `Iteration` owns the limits, the transport and a handle to
the store. All of it is immutable, so one `Iteration` serves every query at once:

```rust
pub struct Iteration {
    client: UpstreamClient,
    delegations: Arc<Delegations>,
    limits: Limits,
}

impl Iteration {
    pub async fn resolve(
        &self,
        request: &Request<'_>,
        deadline: Instant,
    ) -> Result<Message<'static>, IterationError>;
}
```

`resolve` makes one `Walk` and lends it downwards, so a nested address lookup spends from
the same budget as the walk that needed it. It answers with a reply as a name server sends one.
That reply holds the question, the response code, the answer section and, for a denial, the SOA.
So the pipeline reads it the way it reads a forwarded reply, and the answer cache stores it by the
same rules.

The plan passed the answer cache to `resolve`, and what was built takes none. The walk writes
nothing to the cache, and the pipeline stores the client's answer after its rebinding check. A
nested lookup's answer is the case that decided it. Stored in the cache, a name server's address
reaches a client with no rebinding check, and a hostile zone chooses that address. So the walk
keeps such an address in the delegation store, which no client reads, through `keep_address`.

`IterationError` says who caused a failure, and `is_network` answers it. A zone whose servers all
failed, and an alias chain that comes back to a name it passed, are the network's. So are two of
the bounds. A chain longer than the alias bound is what the servers sent. So are more refused
replies than their bound, and the next query meets the same. Review found the first version calling
every bound this server's, so fifteen refused replies were cached and sixteen were not. The query
and lookup bounds, the deadline and a full socket budget are this server's, because a timeout
spends them as well. A store with no usable root is this server's too, and `02-root-priming.md`
is what fills it.

Three rules sit between the reader and the store, because each is about what following a
referral costs. The store has to take it on its counts. It has to name a server the walk can
reach. And a DS question is never referred to the zone it names, because the parent holds those
records (RFC 4035 section 3.1.4.1). Review found the walk asking the child.

A referral whose sets are dead by the clock is used for the one resolution that read it.
A time to live of zero means exactly that (RFC 1035 section 3.2.1). The first
version refused the referral outright, which made a zone with such glue unresolvable. The store
keeps none of it. `absorb` leaves a set that arrived dead out of the merge, so it replaces
nothing, and the store refuses a merge that nobody can use. The test runs on the merge rather
than on what arrived. A zone's own NS set usually carries no glue, and the glue the store holds
is what makes it usable. Review found the first version refusing that upgrade.

The walk sends to no address that is not a host somewhere on a network. Those are 0.0.0.0/8,
loopback, link-local, multicast and the IPv4 broadcast address. Each is in the registries of
[RFC 6890](https://datatracker.ietf.org/doc/html/rfc6890). The rest of those registries is
asked, and that includes the private and the documentation ranges. The rule holds in both families,
and for an IPv4 address in its IPv6 form. Any zone can name any address for its server. A zone that names
127.0.0.1 turns the walk on this server itself, or on a service on this machine. Link-local
holds the metadata service of most clouds. Review found each of them.
A private address is allowed, because a delegation to a server inside the operator's network is
real. The rebinding check is about answers, and this rule is about the servers asked.
`delegation.rs` holds the rule as `sendable`, and the store reads it as well. So the store and
the walk agree on which delegations are usable.

A referral goes into the store, and the walk then asks the store for the closest zone again. The
store merges by rank, so its copy can be better than the referral that arrived. Where the store
holds nothing for the child after the insert, the walk goes on with the referral itself. A DS
question is the common case, because the store answers it from the parent.

A zone whose every server stayed silent is remembered as failing, on its entry in the store, for
as long as `Iteration::with_failure` says. The default is 60 seconds, the same as the pipeline's
`failure_ttl`. The `resolution` setting task below passes that setting through. The next walk that
reaches the zone fails at once and sends nothing, which is what RFC 9520 section 3.2 asks for.
Without it, one zone whose servers are all down costs a timeout per name a client asks about.

Only silence marks a zone, and only whole silence. Every server has to be asked, and every one has
to stay quiet for the whole of its timeout. A server can fail one name and serve the rest, so a
reply that says nothing useful is about its name alone. A server that answered a datagram and then
went quiet on the stream after it replied as well. A wait that the resolution's own deadline cut
short says nothing about the server. A server this resolution did not ask is a server nobody knows to
be down. It had no address, or it was being resolved already. A walk whose deadline
ran out answers `DeadlineSpent` rather than calling the zone unresolvable.

The mark belongs to the NS set that was asked. A walk that started before a new referral arrived
cannot mark the servers the new one names, and a new NS set clears the mark. The same set arriving
again after its old copy died keeps it. When the NS set dies before the mark does, the walk still asks
the parent once. Review found each of these.

`assemble_reaching` holds the reach of a denial (RFC 8020). It does the lookup `assemble` does.
Where the alias chain ends at a name the cache misses, it climbs from that name toward the root.
The first ancestor the cache holds a denial for gives the answer, NXDOMAIN, with the chain that
led there. The climb stops at a cut the store knows, and at a DNAME the cache holds. The cut is
tested at each name before anything the cache says there. The denial is read through
`Cache::denial`, because a cached failure of one type can stand beside a denial of the name.
`Cache::get` answers with the failure. Review found three defects here. The climb started at the
name asked rather than at the end of the chain. The cut was tested after the denial at the same
name. And a failure hid the denial.

The AA half of the rule is the reader's, which stores no NXDOMAIN without AA. A forwarded NXDOMAIN
carries no such proof, so only the recursive mode reads it. `Delegations::is_cut` answers for a
cut whose servers' records died as well, because the zone was delegated there whatever its
servers' lifetimes are. A cut the store evicted no longer stops the reach. That matters only
below a parent that denied a name it delegated. Keeping every cut ever seen is a second table
with no bound. A query with the DO bit never reads the cache, so no answer from here lacks a proof
a validating client asked for.

A restart at a name the chain already passed through is a loop across two zones. The walk ends
it at once. The alias bound ends it as well, but only after twelve more rounds of queries.

### The transport this needs

The existing `UpstreamClient` sends a query and reads a reply, and two things about it are
wrong for a walk.

`Request::from_query` sets RD (recursion desired), because every query this server sends
today asks a resolver to do the work. A query to a name server has RD clear. Asking an
authoritative server to recurse is a question it cannot answer, and some refuse it.

`UpstreamClient::resolve` treats a reply with no answer records as a failure and moves on.
A referral is exactly that reply, so the walk needs the message rather than a verdict.

So this file extracts an `Exchange`: one question to one address, with the flags the caller
chose. It answers with the message that arrived and with the number of queries it charges.
That count matters, because one exchange can send five. An attempt is a datagram, and then a
stream where the reply was truncated. A server that refuses the OPT record earns a second
attempt with no OPT record in it, and a stream in another case earns one more stream in the
caller's case (`04-case-randomization.md`). A walk that charged itself one for each exchange
sends five times the queries its own bound allows.

The count charges an attempt rather than a packet. An attempt that failed before its bytes
left the machine still charges one. A socket budget refusal and a bind failure are work as
well. A walk bounded by the packets that reached the network is not bounded at all. The count
comes back with a failure too, for the same reason.

Three things stay where they are. The socket pool. The fallback to TCP on a truncated reply.
And the retry for a server that dislikes an OPT record. None of them is different for a name
server. The forwarding path keeps its own behavior on top of the same exchange. It reads a
referral as a failure, and it counts the metrics an operator reads per upstream.

The exchange takes a protocol and one address rather than an `Upstream`. A list of addresses
and the one being asked can disagree, and the protocol, the destination and the metric label
then describe different servers. A walk has no `Upstream` to pass either, because a name
server is an address and a transport. Review found the mismatch.

Two types carry the caller's choice. `Recursion` names the bit, because `true` at a call site
says nothing about which kind of server is being asked. `Sending` holds the three values that
belong to this server rather than to the client. Those are the payload size, whether an OPT
record travels, and the recursion choice. `Request` keeps the client's own two flags, so the
coalescing key of `02-forwarder-and-cache/04-request-coalescing.md` does not change.

### Why a referral's data is not in the answer cache

Two stores rather than one, and the reason is the ranking rule of RFC 2181 section 5.4.1.

A delegation is what this server learned about the shape of the namespace. An answer is
what a zone said about a name. They expire differently, they are trusted differently, and
only one of them is ever served to a client. Holding them apart makes the worst case
impossible: no code path runs from glue to a client, because the answer cache never holds
glue.

The ranking inside the store is then a field rather than a second store. Each record set
carries its rank, and the walk reads the highest it holds. A referral cannot replace a set the
zone itself answered with. An address out of an additional section cannot replace one a
zone answered with.

It also keeps the two crates' jobs clean. `cache` stores what gets served, and it knows
nothing about zone cuts. `resolver` knows about zone cuts, and it depends on `cache` rather
than the reverse, which is the rule `docs/00-project/01-architecture.md` states.

The cost is that a restart loses the store. Nothing persists it, and no later phase is
promised here, because a snapshot of it needs a store boundary of its own (ADR-022).
Priming (`02-root-priming.md`) rebuilds the top of the tree in one query, and the rest
rebuilds as queries arrive.

### The budget

Every number is per resolution, and a nested address lookup spends from the same ones.

| Bound            | Value | Why                                                              |
| ---------------- | ----- | ---------------------------------------------------------------- |
| Queries charged  | 64    | The hard bound RFC 9520 section 3 asks for, and the one that fires. Every attempt counts: a retry, a TCP attempt after a truncated reply, an EDNS retry, and every query of a nested address lookup. An attempt that failed before its bytes left the machine counts as well |
| Alias restarts   | 12    | CNAME and DNAME together. A chain of four is common behind a content network, and twelve is past any real one |
| Address lookups  | 8     | Each one is a resolution of its own. Eight name servers with no usable address is a zone nobody can resolve |
| Replies refused  | 16    | A server answering with what the rules refuse is spending our budget. After sixteen the walk stops asking rather than reading more of them |
| Wall clock       | The deadline the caller passes | The pipeline allows 4 seconds for a whole query, so a walk finishes inside that. One number an operator can reason about, and a count plus a timeout multiplies into a number nobody predicted |

There is no separate count of referrals, and the first draft had one. Every referral
followed costs a query, so the query bound fires first and a second number is dead. Depth
is bounded by the rules rather than by a count: each referral goes strictly deeper, and a
name holds at most 127 labels.

The alias bound is not the zone reader's `zone::MAX_CHAIN`, which is 8. That number is
checked while one operator's own file compiles, and this one crosses zones nobody here
controls. Two numbers, because they answer two questions.

The bound on queries holds at each query. `Walk` keeps a `Budget`, a count that every exchange of
the resolution spends from before each query leaves, its nested lookups, its priming and the
forwarders of a stub included. A query that never leaves keeps its count where its attempt
failed, because the walk counts the attempt as work, and gives it back where the attempt was
cancelled. The count is never given back and then taken again, so no other exchange of the walk,
such as the other half of a hedge, can take it in between: review found a failed attempt charged
after the fact, past the bound. A resend after a lost connection that never left, because its new
connection failed, keeps its count the same way: review found it given back as if cancelled. An
exchange that reaches the bound stops there, and the walk ends with the bound spent. So does a
resend after a lost connection that the bound has no room for. So the walk never passes 64, and a
server that answers with one query is asked with one query left. A permit before an exchange asks
for one query left, and two for a hedge.

Two versions came before it, and review found each wanting. The first tested the bound after each
exchange, and one exchange can send five, so a walk finished four past it. The second reserved
five before each exchange, which held the bound and refused a server that would have answered
with one query at 60 of 64. `Exchange::MOST_QUERIES` still says five, the most one exchange
sends: it said four until the plan of the allowance below found the fifth, the stream in the
caller's case after a stream without the OPT record came back in another case.

A reply the rules refuse counts once, whatever the reason. The reply that reaches sixteen ends the
resolution. A server that sends one is not asked again at its other addresses, because it holds
the same zone at each of them.

What one server receives for one question is bounded by RFC 9520 section 3.1: three queries
to one address over one transport, for one name, type and class. Each exchange spends from an
allowance before each query leaves (`02-forwarder-and-cache/01-upstream-client.md`), so no
fallback inside it passes the bound. The forwarding path keeps the allowance of each address in
`resolution.rs`, and the walk keeps one per address and question in `Walk`.

The walk asks each address a whole question in one first exchange. A second exchange for the
same question spends what the first left. There are three: the rest of the case sequence for a
server that replied in another case, the question again without the client subnet option
after a server refused the option (`08-ecs.md`), and the question again at 1232 bytes where the
address lost a datagram of more than 1232 and the zone has no other address to ask
(`11-console-parity/06-transport-settings.md`, task 9c). The second could otherwise take a full
allowance of its own, and one address could receive ten queries for one question. A shortened
query with the same name, type and class spends from the same allowance, because it is the same
query on the wire. It does not stop the walk from asking the question whole. Keyed by the address
alone, an older count made three unrelated questions to one root address refuse a fourth. Review
found that.

The probe of a zone under a negative trust anchor (`07-dnssec-validation/04-trust-anchors.md`)
spends from the budget of its walk as its exchange goes out, before it validates the reply, so
the chase spends from what is left. Review found the probe never charging its exchange.

A stub's forwarders (`09-authoritative-zones/07-zone-types.md`) are asked through
`Resolution::resolve_spending` with the budget of the walk, so they spend it query by query and
stop at the bound between two forwarders. A lookup the deadline cuts short leaves counted what it
sent. Reserving the most every attempt could cost left the walk nothing for the server after the
forwarders, and charging what they cost after the fact charged nothing for a lookup cut short.
Review found both.

The store carries bounds of its own, because a hostile namespace writes into it. A byte
budget for the whole store, a count of name servers per delegation, and a count of address
sets per name server. A referral naming two hundred servers is refused rather than stored.

A bound that is hit ends the resolution with a failure. Whether that failure is cached is
the rule in the Spec section: the network's failures are, and this server's are not.

### Finding a name server's address

A name server named outside the parent zone has no usable glue. Its address needs a
resolution of its own, which is the same state machine one level down. That brings two
problems.

The first is a cycle. `ns.example.org` answers for `example.com`, and `ns.example.com`
answers for `example.org`. The walk holds a set of the names it is resolving addresses
for. A name already in that set is skipped rather than followed. The set is per
resolution, so it costs one small allocation and depth cannot defeat it.

The second is the budget. An address lookup spends from the same query count as the walk
that needed it, so a chain of them cannot multiply the work. The address lookup count
bounds how many start at all.

What was built asks the servers with an address first, in the order of the NS set.
`05-ns-selection.md` later replaced that order with one learned from response times. The servers
named outside the zone come next, in the same order, because each of them costs a lookup before
it costs a query. A server inside the zone with no address is left out, because only the zone
can supply that address. A lookup whose answer holds an alias drops that server, which is the
half of the RFC 2181 section 10.3 rule the reader cannot see. A lookup that fails because the
network failed leaves that server unusable, and the next server gets the question. A bound
spent inside a lookup ends the whole resolution, whoever spent it. Review found the first
version going on to the next server after the refused-reply bound fired.

Which family to ask for, and how many servers to try at once, belong to other files.
`09-outbound-network.md` owns the family and the source address, and `05-ns-selection.md`
owns the order and the concurrency. Until those land, this file needs a rule of its own, so
it has the simplest one: walk the list in the order it was given, ask for A and AAAA
records of a name server's name, and use whichever answers first. What was built asks for A
records first, and for AAAA records where there are none. An NXDOMAIN for the name ends it,
because a name that does not exist has no address of either family. Glue is tried IPv4 first.
Both rules are in `iterate.rs`, one function each.
`09-outbound-network.md` now holds that rule as its `enabled` mode, with the bounds a race
needs. What it built races the two families of an unmeasured server. The lookup of a name
server's own address keeps the A-then-AAAA order of this file in the `enabled` mode.

### Where the pipeline hooks in

What was built carries the walk as a `Forwarder` whose destination is an `Iteration` rather than
an upstream list. Everything after the answer arrives is the same for both modes. That is the
rebinding test, the scrub of what nobody asked about, the answer cache and the failure cache. So a walked
answer passes every rule a forwarded one does. The walk gets the deadline of
`resolution_deadline_ms`, and each name server gets `upstream_timeout_ms`. A walked answer is
logged with the source `recursed`.

The binary holds one delegation store for the whole run, and each revision's `Iteration` shares
it, so a reload keeps what the walk learned. A change of `delegation_bytes` starts an empty
store, because the store sizes its shards once, as it is built. So does a change of `root_hints`,
because other hints are another root, and the old root otherwise stays for the six days it
lives. A reload that changes neither also keeps the priming state, through
`Iteration::keeping`, so a reload during an outage does not forget the cooldown. The cache
generation's key holds the mode, the hints and the store. So an entry stored under one of them is
never read under another.

The reach of a denial is read only for a name the walk answers. A name under a `[[forward]]`
goes to that forward in either mode. A denial the walk cached for its parent says nothing about
what the router there holds. Review found the first version reading the reach for every
route of the recursive mode.

Phase 05 gave a query with the DO bit no signatures in this mode, because the reader kept none.
Phase 07 keeps the signatures over each record that the reader keeps, and checks them
(`07-dnssec-validation/01-chain-of-trust.md`).
The pipeline's tests serve a root on loopback through `Iteration::with_route`. Only the
`test-routes` feature of `resolver` builds it, in a build with debug assertions, and only a
dev-dependency turns that on.

`Route::Upstream` in `pipeline` is the arm for every name no zone and no `[[forward]]`
covers. It gains a second destination, and a setting decides which:

```toml
# server.toml
resolution = "forward"   # the default: hand the question to `forwarders`
# resolution = "recurse" # walk from the root
```

The configuration reader turns the setting and the list into one value rather than keeping
two:

```rust
enum Resolving {
    /// Hand the question to these.
    Forward(Vec<Upstream>),
    /// Walk from the root.
    Recurse,
}
```

So the invalid state does not exist downstream. One file is refused: `recurse` together with a non-empty
`forwarders` list. An operator who wrote both means one of them, and the file cannot say
which. Writing `forwarders = []` beside `recurse` is allowed, since
that says the same thing twice rather than two things. A `[[forward]]` for a suffix stays
valid in both modes, because it is about one suffix rather than about everything else.

`forward` stays the default until phase 07 validation lands, which ADR-009 asks for.

The RA (recursion available) bit follows what the server can do. Today one function
answers that, and it is named `forwards_anything`, which stops being the question once
recursion exists. It is renamed, and its answer widens to include the recursive mode.

### Concurrency and allocation

One walk is one task, and it asks one server at a time. Asking several at once is
`05-ns-selection.md`, and it belongs there because the choice of which to ask is that
file's subject. The loop keeps one owned `Name` for the effective name and one for the
current zone apex, and borrows every reply. So a referral costs one allocation for the
apex, one for the NS set, and one per glue set that survives the rules.

## Tasks

- [x] `Exchange`: one question to one address, RD clear, answering with the message that
      arrived rather than a verdict. It also answers with how many queries it charges, because
      an EDNS retry and a TCP retry happen inside it. The forwarding path keeps its
      behavior on top of it. `Recursion` and `Sending` carry the caller's choice, and the count
      charges an attempt rather than a packet.
- [x] `step.rs` with `Step::read`, in the order the Spec section gives: alias, answer,
      denial, referral, useless. Every outcome carries what the caller needs. `Denied` holds
      the name, the kind, the zone that said it, and the SOA where there is one.
- [x] The alias rules: AA required, a CNAME or ANY question answered rather than followed,
      and records for the new name taken from the same message only where the answering
      zone covers it.
- [x] The referral rules in that reader. One NS set at one owner. Class IN on every record
      read, with the OPT record read as EDNS rather than as data. A strict subdomain of the
      zone asked. An ancestor of the effective name. Glue kept only for a named server at
      or below the zone that sent the referral, which keeps sibling glue.
- [x] A missing in-domain address left as one unusable name server rather than a failure.
      A name server whose own name is an alias is dropped (RFC 2181 section 10.3), where the
      reply itself shows the alias. The address lookup below carries the rest of the rule.
- [x] The reach of a denial: AA required, and a stop at the next known cut or DNAME.
      RFC 8020 then denies no name a child zone answers. The reader holds the AA half, and
      `assemble_reaching` holds the stop, reading the store for cuts. The pipeline reads the
      cache through it in the recursive mode.
- [x] `delegation.rs` with `Delegation`, `Source` and `Signer`. `Signer::Unknown` is the only value this phase produces, and the type holds room for the other two (ADR-009).
- [x] `delegations.rs` with the bounded store, its byte budget and its per-entry counts.
      `closest` takes the question type, so a DS question starts at the parent.
- [x] `walk.rs` with the shared state: what is spent and the names being resolved. The
      records collected across restarts are per question and stay out of it, so a nested
      lookup's aliases cannot reach the client's answer.
- [x] An authoritative reply's own NS set stored at the `Zone` rank, which is where
      the higher-ranked copy comes from.
- [x] A delegation whose every address expired dropped rather than repaired, so the walk
      goes back to the parent for a fresh referral. `closest` passes it over, and a server named
      outside the zone keeps a delegation usable with no address.
- [x] `iterate.rs` with the loop: ask, read, act, repeat. `Iteration` holds immutable
      limits, and `resolve` makes one `Walk` and lends it to every nested lookup.
- [x] The five bounds, with the table above beside them in the code. The store's own byte
      and per-entry counts landed with `delegations.rs`.
- [x] The interim rule for which address to ask for, in one place, so
      `09-outbound-network.md` replaces it rather than hunting for it.
- [x] Alias restarts that keep the records already collected, for CNAME and DNAME together
      on one count.
- [x] DNAME rewriting: strictly below the owner, YXDOMAIN where the result passes 255
      octets, and the synthesized CNAME kept in the answer beside the DNAME. It replaced
      `Useless::Rewritten` in the reader with a restart.
- [x] Address lookups for a name server outside the child zone, with the cycle set and the
      shared query count. A lookup that meets an alias drops that server (RFC 2181 section
      10.3), which is the half of that rule the reader cannot see.
- [x] A name server address that a nested lookup found kept in the delegation store at the
      `Answer` rank, checked against the zone that answered for it. The next walk into that
      zone asks the server without a lookup.
- [x] The four ranks on every set in the store, and the rule that a lower rank never
      replaces a higher one. It holds for an NS set and for a name server's addresses. The
      two authority-section ranks are apart, so a referral cannot overwrite the copy a zone
      gave about itself.
- [x] A failure cached only where the network caused it, for `failure_ttl` seconds, through
      the failure cache this build already has. A spent budget, a deadline and a capacity
      refusal are this server's own and are not cached (RFC 9520 section 3).
      `IterationError::is_network` draws the line. Where it holds, the pipeline marks the
      answer failed.
- [x] A name inside a zone already known unresolvable answered from that failure rather
      than walked again, which is what stops one broken zone costing a query per name.
- [x] The `resolution` setting in `server.toml`.
      It is read into `Resolving` so the invalid state
      does not exist downstream. `forward` is the default. A file that writes `recurse`
      beside a non-empty `forwarders` is refused. Its row goes in
      `manual/configuration.md`. The delegation store's byte budget becomes a setting in the
      same change, with a row of its own, because `Delegations::DEFAULT_BYTES` is a constant
      today. The recursive mode reads the cache through `assemble_reaching`. It passes `failure_ttl`
      to `Iteration::with_failure`. And it puts the mode in the cache generation's key, so a
      forwarded NXDOMAIN is never reached through.
- [x] `forwards_anything` renamed to `offers_recursion`, and the RA bit set in the recursive
      mode through it.
- [x] The crate description in `crates/resolver/Cargo.toml` rewritten, because the crate
      stops being only a forwarder.
- [x] A fuzz target for `Step::read`, since it reads a message from a server nobody here
      controls. It is `step_read` in `crates/resolver/fuzz`, a cargo workspace of its own, and
      its seeds come from `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p resolver seeds`.
- [x] `docs/00-project/03-rfc-index.md` rows for every document this file implements, with
      the status the code earns. RFC 8020 is `partial`: the reach stops at a cut the store
      knows, and a cut it evicted no longer stops it.
- [x] The root delegation comes from the store rather than from a constant here, because
      `02-root-priming.md` owns the hints and the priming query. Tests seed it by hand, and a
      store with no usable root primes, and a priming that fails answers `IterationError::Priming`.
- [x] An alias that its server leaves open is asked again (the maintainer, 2026-11-19:
      `www.outlook.com` and `outlook.office365.com` got SERVFAIL). The servers of `cloud.microsoft`
      answer a CNAME inside their zone alone, with no SOA. The walk read that as a NODATA of the
      target with no proof, so a signed zone failed validation and an unsigned one gave a CNAME
      with no address. Now only an SOA after the chain makes a NODATA, and the walk restarts at
      the target otherwise. A reply with an alias that leads nowhere is `Useless::Unrelated`.

## Testing

The reader and the walk are tested apart, because one has no IO and the other is all IO.

**The bound of the walk.** A server that answers with one query is asked with one to four
queries left. A walk that starts with 60 of 64 spent sends four more and no fifth. The question
again without the client subnet option stops at the bound of the walk. The forwarders of a stub
stop at the bound between two of them, and a lookup the deadline cuts short leaves counted what it
sent. A probe is counted before it validates, and a query withheld after a reply counts as a
reply in the loop and in the hedge alike.

**What one address receives.** The zone of a client subnet query is a scripted server that
truncates every datagram, refuses the OPT record over the stream, rewrites the case of the stream
without it, and refuses the option. The walk sends it three datagrams and three streams for the
question, the retry without the option included. A shortened query and the whole one share the
allowance of one address, and the second address of a hedge needs a datagram left.

**The reader, over hand-built messages.** One test per rule, and each message is one this
test wrote:

- **An answer ends it.** Records of the type asked for, at the effective name, AA set.
- **An answer without AA does not end it.** The same message with the bit clear is a server
  talking about a zone it does not hold.
- **An alias is read before a referral.** A message holds a CNAME in the answer section and
  a referral for its target. It reads as a restart rather than as a delegation.
- **A referral moves it.** NS records in the authority section, empty answer, AA clear, and
  the child apex below the zone asked.
- **NODATA is not a referral.** NOERROR with AA, an empty answer, a SOA in the authority
  section, and no NS records read as a delegation.
- **An NS set with no SOA is a referral with AA set as well.** The same reply read as NODATA
  denies a name that exists (RFC 2308 section 2.2).
- **A denial with no SOA answers and does not cache.** The outcome carries no lifetime, so
  nothing is stored and the client still gets the truth.
- **A CNAME question is answered rather than followed**, and so is an ANY question.
- **An alias without AA is not followed.** A referral carrying a CNAME in its answer
  section does not move the effective name.
- **Records for the new name are taken from the same message only in bailiwick.** A server
  authoritative for the alias and not for its target costs a new query.
- **An alias that its server leaves open is asked again.** A CNAME inside the zone with nothing after it, no SOA and no
  referral restarts the walk at the target. An SOA after it makes a NODATA of the target, and an NSEC alone does not.
- **An alias that leads nowhere says nothing.** The walk asks the next server.
- **An OPT record does not fail the class test**, because its class field is a payload
  size.
- **A message with a SOA and NS records reads as a denial**, which is the safer of the two
  readings.
- **NXDOMAIN stops the walk**, and its denial covers a longer name, but only down to the
  next known cut.
- **A referral to the same zone is refused**, which is the loop a hostile server tries.
- **A referral to a zone above is refused**, which is the step backwards.
- **A sideways referral is refused**, against the effective name rather than the client's,
  so an alias followed earlier moves the test with it.
- **Two NS owners in one authority section are refused**, because no zone sends two
  delegations in one message.
- **A record of another class is not read**, in the NS set, the SOA, the alias and the glue.
- **Glue for a name nobody delegated to is dropped**, even inside the child zone.
- **Glue outside the parent zone is dropped.** A referral to `example.com` from `com` carrying an
  address for `ns.provider.test` keeps the name server and drops the address.
- **Sibling glue is kept.** The root's referral to `com` keeps the address of
  `a.gtld-servers.net`, and a referral from `com` keeps one for `ns.provider.com`.
- **A referral with no glue for an in-domain server** leaves that server unusable and the
  others usable.
- **A name server whose name is a CNAME is dropped.**
- **An alias restarts the walk**, and the CNAME stays in the final answer.
- **A DNAME rewrites the name**, applies only below its owner, and answers YXDOMAIN where
  the result passes 255 octets.
- **A DNAME with no CNAME beside it gets one**, built here, because a client that does not
  know the type needs it.
- **A chain that ends in NXDOMAIN in one reply reads as a denial of the target**, with the
  alias collected, rather than as a restart.

**The walk, against a namespace this test serves.** A fixture holds three servers on
loopback: a root, a `com` server, and an `example.com` server. Each answers from a table
this test wrote, and the store is seeded with the root by hand. Then:

- **A name three cuts deep resolves**, in two referrals and one answer: the root refers to
  `com`, `com` refers to `example.com`, and that zone answers.
- **A second name in the same zone sends one query.** The delegations are known, so the
  walk skips the root and `com` and asks `example.com` alone. Asking for the same name
  again proves the answer cache rather than the store.
- **A higher rank outranks a lower one.** The walk asks the zone for its own NS records,
  and the next resolution uses that set rather than the parent's. A later referral does not
  overwrite it either, which is the two authority ranks staying apart. An address from an
  additional section does not replace one a zone answered with.
- **A name server with no usable glue is resolved separately**, and the query count says so.
- **A referral loop ends at the query bound**, with a failure rather than a hang. The
  count of queries sent is the number that fires, because a referral costs one.
- **A name server that points at itself ends**, because the cycle set holds its name.
- **A nested lookup's aliases stay out of the client's answer.** A name server's name is an
  alias of another name, and the answer the client reads holds neither record.
- **Expired glue sends the walk back to the parent**, which answers with a fresh referral,
  and the name resolves.
- **A dead name server costs one timeout and the walk still answers**, because another
  server in the set replies.
- **A zone whose every name server is dead fails inside the deadline**, and that failure is
  cached, so the second query sends nothing.
- **A spent budget is not cached.** The same name resolves on the next query once the
  namespace behaves, which is what separates our failures from the network's.
- **A server that keeps sending refused replies stops being asked** at the refused-reply
  bound.
- **A referral naming two hundred servers is refused** rather than stored, and the store's
  byte budget holds under a namespace built to fill it.

**Fuzzing.** `Step::read` takes bytes from a machine on the internet, so it gets a target
of its own. The seeds are a referral, an answer, a NODATA and a truncated message. The
rules are the ones every parser here follows, plus one of this file's own. Never panic, and
never return an outcome holding a record the bailiwick rule refuses.

**Differential testing.** This is where the project starts comparing itself with another
resolver, which is the correctness net a from-scratch walk needs. The same question goes to
this server and to Unbound, and the two answers are compared by response code and by
record set. It is a script rather than a `cargo test`, because it needs the internet and
another program, and `docs/05-recursive-resolver/00-phase.md` names it as a phase goal.

**By hand, against a running server.**

```bash
# With resolution = "recurse" and no forwarders.
dig @127.0.0.1 -p 5300 www.example.com A        # NOERROR, from the root down
dig @127.0.0.1 -p 5300 nothing.example.com A    # NXDOMAIN, with example.com's SOA
dig @127.0.0.1 -p 5300 example.com MX +noall +authority   # NODATA, with the SOA
```

## References

- [RFC 1034](https://datatracker.ietf.org/doc/html/rfc1034) section 4.3.2 - the algorithm
  this file implements.
- [RFC 1035](https://datatracker.ietf.org/doc/html/rfc1035) sections 7.1 and 7.2 - what a
  resolver does with a reply.
- [RFC 2181](https://datatracker.ietf.org/doc/html/rfc2181) section 5.4.1 - the ranking of
  data. Section 10.3 - a name server's name is not an alias.
- [RFC 2308](https://datatracker.ietf.org/doc/html/rfc2308) section 2 - NODATA against a
  referral.
- [RFC 8020](https://datatracker.ietf.org/doc/html/rfc8020) - how far a denial reaches.
- [RFC 6672](https://datatracker.ietf.org/doc/html/rfc6672) sections 2.2 and 3.4.1 - DNAME
  in a resolver, and the name that grew too long.
- [RFC 9471](https://datatracker.ietf.org/doc/html/rfc9471) section 3 - glue a referral has
  to carry.
- [RFC 9520](https://datatracker.ietf.org/doc/html/rfc9520) section 3 - bounds, and
  remembering a failure.
- [RFC 6890](https://datatracker.ietf.org/doc/html/rfc6890) - the special-purpose address
  registries. The walk refuses the ranges in them that are not a host on a network.
- [RFC 4035](https://datatracker.ietf.org/doc/html/rfc4035) section 3.1.4.1 - why a DS
  question goes to the parent.
- `02-root-priming.md` - where the first server set comes from.
- `03-qname-minimization.md` - sending less of the name to each server on the way down.
- `05-ns-selection.md` - which server of a set to ask, and how many at once.
- `09-outbound-network.md` - which address family to ask from, and from which address.
- `02-forwarder-and-cache/01-upstream-client.md` - the transport this reuses.
- `04-blocking-and-first-deploy/12-reverse-forwarding.md` - the routing arm this adds a
  destination to.
