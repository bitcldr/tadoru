# QNAME minimisation

Tracked in [#48](https://github.com/bitcldr/ariadne/issues/48).

## What

The walk stops telling every server the whole name. It asks each one only as much of the
name as that server can answer about, which is one label past the zone it holds. The root
is asked about `com`, the `com` servers are asked about `example.com`, and only
`example.com`'s own servers hear `secret.internal.example.com`.

The name that goes out is therefore a third name, beside the two
`01-iterative-resolution.md` already has. The client's name is what arrived. The effective
name is what the walk works on after an alias. The outbound name is the shortened one this
file builds, and it exists for one hop.

This is [RFC 9156](https://datatracker.ietf.org/doc/html/rfc9156), which replaced
RFC 7816. The file follows the algorithm of its section 3 and its
limits. It adds one rule of its own, for servers that answer an intermediate name
wrongly.

## Why

Privacy, and it is the only reason. A resolver that sends the whole name to every server on the
way down tells three parties what a client asked for: the root operator, the registry
operator, and anybody watching the wire. None of them needs the whole name. The root needs one label to
send the resolver to `com`.

The name is the sensitive part of a DNS query. It names the company, the project, the
device, or the illness somebody looked up. The address it resolves to is often shared by a
million sites, so the name is what identifies the person.

There is a second benefit, and RFC 9156 section 5 names it. A denial for a name that does not exist covers
everything under it (RFC 8020). So one NXDOMAIN for a nonexistent top-level name answers
every query beneath it. That saves queries at the root rather than
costing them.

The cost is real and the same section measures it: up to 26 percent more lookups and up to
5 percent more failures, both softened by a warm cache. The failures are the reason this
file has a mode that recovers from them, and the Design section says how.

## Spec

Every rule below is from RFC 9156. This file writes "requires" where that document is
binding and "recommends" where it gives advice.

### The name to send

Take the name the walk is resolving now, which is the effective name of
`01-iterative-resolution.md` rather than the client's where an alias moved it. Cut it back to
one label more than the longest name the server is known to be authoritative for
(section 2.2). Then walk down a label at a time. Every boundary is tried, because a zone cut
does not have to exist at each one.

### The type to send

The type is fixed rather than taken from the client's question, and the reason is the point
of the whole feature (section 2.1). A type derived from the question leaks the thing
minimisation hides. It is not that the client's type never appears: a client asking for A
gets A on the wire, and that is a coincidence rather than a copy.

The document allows any type whose authority always lies below the zone cut. It excludes DS,
NSEC, NSEC3, OPT, TSIG, TKEY, ANY, MAILA, MAILB, AXFR and IXFR.

RFC 9156 relaxed RFC 7816's advice to use NS. Authority for an NS record sits on the child
side. A parent answers a referral for it the same way it answers one for any other type. So
NS has no added value.

The document calls A and AAAA always good candidates. They are the least likely to upset DNS
software and middleboxes. They also blend into the traffic of resolvers that do not
minimise, which hides the fact that this one does.

One efficiency note comes with that. Choosing the type that arrives most often saves a
query, because the last minimised step and the real question then coincide. The choice is
still fixed rather than copied from the query in hand.

### The algorithm

Section 3 gives it as numbered steps. They map onto the walk of
`01-iterative-resolution.md` step for step.

0. Answer from the cache where it holds the answer.
1. Take the closest usable delegation, which the document calls the ancestor. For a
   parent-side type such as DS, the match is on the name minus one label. Otherwise it is
   the longest match on the name.
2. The child starts as the ancestor.
3. Where the child reaches the name, ask the real question at the ancestor's servers. For a
   parent-side type such as DS, the child stops one label short instead. The real question
   still goes to the ancestor, which is the parent zone. A CNAME or a DNAME answer
   restarts the whole thing at step 0 with the new name.
4. Otherwise add the next label or labels, by the schedule below.
5. Ask the cache about the child with the original type. A cached NXDOMAIN answers the
   client and stops, because a denial covers the names below it. A cached NOERROR or NODATA
   sends the walk to step 3.
6. Otherwise send the query for the child, with the chosen type, to a server of the
   ancestor.

Step 6 has five outcomes, and each is one of the outcomes the walk already reads:

- A referral. Store its NS set and go back to step 1, one zone deeper.
- A DNAME. Treat it as a DNAME for the original question and restart at step 0.
- Any other NOERROR, including NODATA. Store it and continue from step 3 with the whole
  name, so this resolution stops shortening. The document says that in those words. It holds
  even where the answer is a CNAME, because that CNAME is about the intermediate name rather
  than about the client's. The reason to stop is that the answer proves the ancestor
  is authoritative for the intermediate name. There is no zone cut at that name, so another
  short query learns nothing about where to go next.

  The cost is worth writing down. A zone cut can still sit deeper, and then the whole name
  reaches a server that is not authoritative for it, which answers a referral. So step 6c
  trades a little of the privacy for a query. Review raised it, and this file follows the
  document rather than inventing a rule the rest of the internet does not implement. The
  server that sees the name is one already authoritative for an ancestor of it, which saw the
  name one label shorter a moment before.
- NXDOMAIN. The denial covers the names below it, so the client is answered and the walk
  stops.
- A timeout or another response code. The document allows a retry against a different
  server of the ancestor.

### The limits

A resolver that minimises requires a limit on the outgoing queries per client request
(section 2.3). That is the one binding rule in the section, and `01-iterative-resolution.md`
already carries such a limit for every resolution.

Adding several labels at a time is allowed as a way to cut that cost. A resolver that does
it requires a maximum number of minimisation steps, and the document recommends 10. It also
allows a number of steps that add one label each, and calls 4 a good value. The labels that
are left over are spread across the steps after those, with the remainder going to the last
ones. For 18 hidden labels the schedule is 1, 1, 1, 1, 2, 2, 2, 2, 3, 3.

### Labels that hide nothing

Section 2.3 allows one heuristic. A label that starts with `_` is a protocol label rather
than a name somebody typed, so sending it early leaks nothing. The document's own example is
`_25._tcp.mail.example.org`, whose two protocol labels can go out together.

The rule this file takes from it is that a step never ends on a label starting with `_`. So
under `example.org` that name costs two steps rather than three: `mail.example.org` first,
because that label is somebody's choice, and then the whole name.

### Stubs and forwarders

A stub or a forwarding resolver is allowed to minimise (section 2.4). It buys little. Minimising towards a resolver
that then resolves the whole name hides nothing from that resolver. And without a store of
zone cuts the number of outgoing queries rises sharply.

### What the document does not give

Where minimisation fails, the document gives no fallback to the whole name. It offers two
remedies. The retry of step 6 against another server, and the indirect one of choosing a
type that middleboxes tolerate. That silence is a problem in practice, and the Design
section answers it with a setting rather than by inventing a rule.

## Design

Crate `resolver`, inside the walk rather than beside it. Minimisation changes which name goes on the wire and
nothing else. So it is a function that produces the outbound name, plus a counter that says
where the walk stands.

### The three names

```rust
/// The names one resolution works with. Three, because they differ.
struct Names {
    /// What the client asked for. It never changes, and it is what the answer is
    /// about.
    client: Name<'static>,
    /// What the walk is resolving now. An alias replaces it.
    effective: Name<'static>,
    /// What the next query carries. One label more than the ancestor zone, and it
    /// lives for one hop.
    outbound: Name<'static>,
}
```

`01-iterative-resolution.md` promised this third name and left it to this file. Keeping all three in one place is what stops the
mistakes. A rule read against the outbound name where it needed the
effective one is a bug. It shows up on a name with many labels alone.

Every rule of feature 01 that reads a name reads the effective one. The bailiwick test, the
ancestor test and the alias test are about the question the client is having answered. The
outbound name is only ever what one query carries.

### The minimiser

One type, no IO:

```rust
pub struct Minimiser {
    mode: Mode,
    /// At most this many steps, whatever the label count is. RFC 9156 section 2.3
    /// recommends 10.
    max_steps: u8,
    /// How many of those steps add a single label. The document calls 4 a good
    /// value.
    one_label_steps: u8,
    /// The type every minimised query carries, fixed rather than copied from the
    /// client's question.
    qtype: RecordType,
}

impl Minimiser {
    /// The next outbound name, or `None` where the walk has reached the effective
    /// name and the real question goes out.
    pub fn next(&self, ancestor: &Name<'_>, name: &Name<'_>, sent: u8)
        -> Option<Name<'static>>;
}
```

`next` is a pure function of the ancestor, the target and the step number. So the schedule
is a unit test over label counts rather than something that has to be watched in a live
walk.

What was built takes no question type. The one rule that needed it is the DS rule, and the walk
already holds it: the store answers a DS question from the parent, so the walk's ancestor is
already one label short. The name one label short is still asked about on the way, and its
referral takes the real question to the parent. The first version also stopped the shortening
there, and then the zone above the parent heard the whole name. Review found it. The tenth step
is always the real question, because RFC 9156 counts it among the ten.

The schedule follows section 2.3. The first `one_label_steps` steps add one label each. The
labels that are left are spread over the steps that remain, and the remainder goes to the
last ones. That is the 1, 1, 1, 1, 2, 2, 2, 2, 3, 3 the document gives for 18.

A label starting with `_` is added together with the label after it, because it hides
nothing.
That saves a query on every SRV, TLSA and DKIM lookup, which is a large share of what a
mail server asks for.

### The mode, and the servers that answer wrongly

```toml
# server.toml
qname_minimization = "relaxed"   # the default
# qname_minimization = "strict"
# qname_minimization = "off"
```

`relaxed` minimises, and where a minimised step fails it asks the whole name once at the
same ancestor. `strict` minimises and never falls back, so a broken zone stays broken.
`off` sends the whole name, which is what the server does today.

The fallback exists because of one common fault. A name in the middle of a chain often exists only
because something below it does. The right answer for it is NOERROR with no records. Some servers answer NXDOMAIN instead. A resolver that believes that denial refuses
every name under it, and the zone becomes unreachable through this server while it works
through everybody else's.

So in `relaxed` mode one condition triggers the fallback: no server of the ancestor gave a
usable answer for the short name. A denial from one, a timeout from another and a SERVFAIL
from a third is that condition as much as three denials are. A referral or any NOERROR from
one of them is a usable answer, and then nothing falls back.

The whole name then goes out once, and the answer to that is read like any other answer.

Four rules keep the fallback from becoming a hole, and review found every one of them
missing.

The plan sent the short query to every server of the ancestor first. Then one broken server out
of several was no reason to send the whole name. What was built drops that rule, and the
first denial is the trigger. A name that does not exist is common, and every server of its zone
denies it. Under `com`, the rule cost thirteen queries and then the fallback for each such name,
out of a budget of 64. Unbound's relaxed mode takes the first denial the same way. What it gives up is
the whole name of a name that does not exist. It goes to a zone that just denied part of it.

A denial the walk is about to disbelieve is not stored. Storing it and then ignoring it
answers the next client from a denial this one refused to act on. Two clients then get
different answers for one name, by the order they arrived in.

What is kept is the fact of the disbelief. `Disbelieved`, in `minimise.rs`, holds the zone and
the shortened name until the denial's own lifetime ends, 4096 names at most. The zone chooses
that lifetime, so it is capped at three hours, the most RFC 2308 section 5 advises for a
negative answer. A reload keeps the names where the store of zone cuts is the same one. The next name
under that shortened name goes to the zone whole at once, which is what the fallback sends
after one more denial. So it saves that query and changes no answer. It spends the one
fallback of its resolution as the fallback does. Where that fallback is spent, the shortened
query goes out and its denial is believed, as before. The first build kept nothing. A packet
capture of the phase 05 exit check then showed the shortened name asked again for every new
name under it.

At most one fallback runs per resolution, and it spends from the same query budget. Without
that bound a hostile ancestor answers NXDOMAIN at every step. Each one then turns into a
whole name on the wire, which is the privacy this feature exists to keep.

A denial that DNSSEC proved is never disbelieved. Phase 07 brings that proof, and the rule
is written here so the fallback does not have to be revisited: a proven denial is the truth,
and the fallback is only for a server whose word is all there is.

A counter says how often a fallback happened, and the log line names the zone. A zone that
needs the fallback is a zone somebody has to fix.

`strict` is for an operator who prefers losing a name to leaking it. The manual says that
in those words, because it is a real trade and not a tuning knob.

The default is `relaxed` for one reason: a server that stops resolving names other
resolvers resolve gets replaced, and then the privacy is worth nothing.

### What was built

The walk of `01-iterative-resolution.md` holds the three names as three values in one loop,
rather than a struct. The client's name is the request's, and the effective name moves on a
restart. The outbound name lives for the one shortened query that carries it. `Iteration::shortened`
sends that query and says what the walk does next. A referral moves the ancestor. A NODATA, or
any other answer, stops the shortening for the rest of that name, as step 6c says. A denial is
where the modes part, and a DNAME rewrites the walk's own name and restarts it.

The fallback asks the whole name once, at the zone that denied the short one. Where that answer
is a referral, the shortening starts again below it, so the zones below still hear one label at a
time. Review found the first version stopping the shortening after a fallback, which sent the
whole name to every zone below. The bound of one fallback holds for the whole resolution, its
alias restarts included, and a second denial is believed.

Only a zone whose servers all failed the short name, or a denial, starts the fallback. A bound
spent on the way ends the resolution, as it does everywhere. A shortened query never marks a zone
as failing, because a zone silent for the short name can answer the whole one. And a shortened
query spends from the budget without holding the address to the question. A later whole query
with the same name and type is another question, read by other rules. Review found each of
these.

The walk reads the cache at each shortened name, with the client's type, before it asks. A
cached denial answers the client. A cached answer means the name exists, so it needs no query,
and the shortening goes on from it (step 5, back to step 3). The first version stopped the
shortening there, which review found. The cache generation's key holds the minimisation mode,
because `strict` stores a denial that `relaxed` tests with the whole name first. A query with the DO or
CD bit reads nothing, the same as the pipeline holds it. The walk writes two things there. One is a
NODATA for the shortened name and the fixed type. The other, in `strict` mode, is a denial of the
shortened name.
Both carry an SOA, or nothing is written. Neither holds an address or an alias, so neither can
reach a client past the rebinding test. That is why the walk writes nothing else. A positive answer
for a shortened name is not stored. It costs one query where a client later asks the fixed type
at that name.

The pipeline lends the walk its cache and the generation of the policy it builds, through
`Iteration::caching`. A shortened query carries none of the client's flags, because nothing about
it is the client's.

### Where it does not apply

A forwarded question is not minimised. Sending a short name to a forwarder that then
resolves the whole thing hides nothing from it, which section 2.4 says, and it costs
queries. So the setting is read on the recursive path alone. In the forwarding mode it is inert rather than
refused. An operator who switches to `recurse` later wants the setting they wrote to take
effect.

The last query of a walk is never minimised. It is the real question with the client's own
type, and it goes to the servers of the zone that holds the name. For a DS question that
zone is the parent, which is the rule `closest` already carries in feature 01.

A shortened query is read by a different set of rules than a whole one, and feature 01's
reader takes which kind it was. At a shortened name, a CNAME or a positive answer means stop
shortening rather than restart or done. Reading the two alike restarts the walk at an alias
belonging to a name the client never asked about, which review found.

A DNAME is the exception, and step 6b is why. A DNAME rewrites every name below its owner,
so it rewrites the client's name too. It restarts the resolution at step 0 whatever the
query carried.

Every rule that matches a reply reads the name that went out. For a shortened query that is the outbound name in
three places: the question section of the reply, the owner of each record, and the name a
denial is about. Feature 01's `Denial` carries that name for the same reason.

### What may be stored

Everything a minimised query answers is about the outbound name and the fixed type, rather
than about the client's question. So the key is the pair that went on the wire, and nothing
is stored under the client's name or type.

A NODATA for an intermediate name is a denial of one type at that name. It is stored as
that, which the `DenialKind` of feature 01 already separates from a name-wide denial. It is
stored only where the reply carried a SOA to give it a lifetime. A resolver that stored it as a
denial of the name answers the client's question with a denial the server never gave.

An NXDOMAIN for an intermediate name is a denial of that name and of everything under it.
That is the RFC 8020 rule feature 01 states, with the same limits: AA set, and no further
than the next known cut. It is stored once and answers every later query below it, which is
where the saving at the root comes from. In `relaxed` mode it is stored only where the walk
believes it, which the rules above define.

A positive answer for an intermediate name is stored under that name and the fixed type.
Neither it nor an intermediate CNAME touches the effective name or the records collected for
the client, because neither is part of the client's answer.

A referral's NS set and its glue go to the delegation store alone, at the ranks feature 01
gives them. Nothing about a referral reaches the answer cache.

### Metrics and the log

One counter for minimised queries sent and one for fallbacks, both under the `dns_` prefix.
A fallback also writes one line at debug level with the zone and the intermediate name.
That pair is what an operator reports to whoever runs that zone.

## Tasks

- [x] `Names`, with the client, effective and outbound names in one place, and every rule of
      feature 01 reading the effective one. They are three values in the walk's one loop rather
      than a struct.
- [x] `Minimiser::next`: the schedule of section 2.3, with `max_steps` at 10 and
      `one_label_steps` at 4.
- [x] The leftover labels spread over the steps that remain, with the remainder on the last
      ones, so 18 labels give 1, 1, 1, 1, 2, 2, 2, 2, 3, 3.
- [x] A step that never ends on a label starting with `_`, so a run of them goes out with
      the label below.
- [x] A fixed type for every minimised query, A by default, chosen without reading the
      client's question.
- [x] The cache read at each child with the original type, which is step 5, so a cached
      denial answers without a query.
- [x] Each outcome of step 6 wired to the outcome the walk already reads: a referral back to
      step 1, a DNAME to a restart, any other NOERROR to the real question, NXDOMAIN to an
      answer.
- [x] Feature 01's reader taking which kind of query it is reading, and answering
      `StopShortening` for a CNAME or a positive answer at a shortened name. A DNAME at a
      shortened name answers `StopShortening` as well, with the DNAME alone.
      The DNAME rewrites the client's name too, so the walk restarts from it, and the step 6
      task below owns that restart.
- [x] Every rule that matches a reply reading the name that went out, which is the outbound
      name for a shortened query, including the name a denial is about.
- [x] The child stopping one label short for a parent-side type, and the real DS question
      going to the ancestor.
- [x] `qname_minimization` in `server.toml` with `relaxed`, `strict` and `off`, `relaxed` as
      the default, and a row in `manual/configuration.md`.
- [x] The fallback in `relaxed` mode, on an intermediate NXDOMAIN and on a failure from
      every server of the ancestor, asking the whole name once.
- [x] The fallback's trigger: the first denial of the short name, or a failure from every
      server of the ancestor. The plan asked every server first. What was built does not, because
      a name that does not exist then cost every server of its zone. The Design section
      says why.
- [x] A denial the walk is about to disbelieve left unstored, and at most one fallback per
      resolution, spending from the same budget.
- [x] The setting read on the recursive path alone, and inert in the forwarding mode.
- [x] Everything stored under the outbound name and the fixed type, never under the client's
      name or type. A NODATA is a denial of one type at that name, with a SOA, and never a
      denial of the name itself.
- [x] An intermediate answer and an intermediate alias kept out of the effective name and out
      of the records collected for the client.
- [x] The two counters and the debug line naming the zone that needed a fallback.
- [x] `manual/configuration.md` says what each mode costs, in the words an operator needs:
      `strict` loses names that other resolvers resolve.
- [x] `docs/00-project/03-rfc-index.md`: RFC 9156 moves off `planned`, and RFC 7816 keeps
      its row as the document it replaced.
- [x] Remember a shortened name the `relaxed` mode already tested. A packet capture of a live
      run showed each new name under a denied `mail.example.org` asking `mail.example.org`
      again before the whole name. That is one query per new name. Found in the exit check of phase 05,
      and built as `Disbelieved`.

## Testing

**The schedule, as a unit test over label counts.** No socket, no walk:

- **Four labels below the ancestor give four steps of one label each.**
- **Eighteen labels give 1, 1, 1, 1, 2, 2, 2, 2, 3, 3**, which is the example in the
  document.
- **A name at the ancestor gives `None`**, because the real question goes out instead.
- **A name one label below the ancestor gives no step**, because the child reaches the name
  at once and the real question goes out.
- **A DS question stops one label short**, and the real question goes to the ancestor.
- **A step never ends on a label starting with `_`.** Under `example.org`,
  `_25._tcp.mail.example.org` costs two steps rather than three: `mail.example.org`, then the
  whole name.
- **The step count never passes `max_steps`**, whatever the label count is, and the last
  step carries whatever is left.

**The walk, against the namespace fixture of feature 01.**

- **The root is asked about one label.** A query for `a.b.example.com` sends `com` to the
  root, and the fixture asserts what each server received.
- **No server sees more of the name than it answers for.** Each server in the fixture
  records the names it was asked, and the test holds every one of them to its own zone.
- **The type on the wire is the fixed one.** The client asks for MX, and every shortened
  query carries A. The client's own type appears in the last query alone.
- **A cached denial answers without a query**, which is step 5.
- **An intermediate NODATA does not deny the client's name.** The walk continues, and the
  client gets the answer from the zone below.
- **An intermediate NXDOMAIN answers the client in `strict` mode**, and a later query for a
  longer name under it sends nothing.
- **Nothing is stored under the client's name or type.** After a resolution, the cache holds
  entries for the intermediate names with the fixed type, and none for the client's pair
  beyond the answer itself.
- **An intermediate NODATA without a SOA is not stored**, which is feature 01's rule reaching
  this path.
- **A referral in the middle of minimisation moves the ancestor**, and the next outbound
  name is one label past the new zone.
- **A CNAME for an intermediate name does not restart the walk.** It is about that name
  rather than about the client's, so the real question still goes out. The alias reaches
  neither the effective name nor the client's answer.
- **A DNAME for an intermediate name does restart the walk**, because it rewrites the
  client's name as well. The query kind does not change that.
- **A denial from a shortened query names the outbound name**, not the client's.

**The fallback.**

- **A server that answers NXDOMAIN for an empty non-terminal is survived in `relaxed`
  mode.** The whole name goes out once and the name resolves.
- **One broken server of three is not a fallback.** The other two answer correctly, and no
  whole name goes on the wire.
- **A mixture is a fallback.** One server denies, one times out and one answers SERVFAIL, and
  the whole name goes out once.
- **The disbelieved denial is not stored.** The next query for the same name walks again
  rather than reading a denial this resolution refused.
- **A disbelieved name is not asked again.** A second name under it goes to the zone whole at
  once, and the zone hears the shortened name one time.
- **An ancestor that denies every step costs one fallback, not one per step**, which is the
  bound that keeps the whole name off the wire.
- **The same zone fails in `strict` mode**, which is the trade the mode names.
- **A fallback increments its counter and writes one line** naming the zone.
- **`off` sends the whole name to every server**, which is one test that the setting is read
  at all.

**By hand, against a running server.** The proof is on the wire, so it needs a capture:

```bash
# With resolution = "recurse".
sudo tcpdump -ni any -s0 'port 53' &
dig @127.0.0.1 -p 5300 a.b.example.com A
# The query to a root server holds `com`, not `a.b.example.com`.
```

## References

- [RFC 9156](https://datatracker.ietf.org/doc/html/rfc9156) - the algorithm in section 3,
  the type in 2.1, the name in 2.2, the limits and the `_` label rule in 2.3, stubs in
  2.4, the measured cost in 5.
- [RFC 7816](https://datatracker.ietf.org/doc/html/rfc7816) - the experimental document
  RFC 9156 replaced.
- [RFC 8020](https://datatracker.ietf.org/doc/html/rfc8020) - why a denial for a short name
  answers every longer one.
- [RFC 6895](https://datatracker.ietf.org/doc/html/rfc6895) section 3.1 - the type list
  RFC 9156 picks from.
- `01-iterative-resolution.md` - the walk this changes, the three names, the ranks, and the
  bound on queries per resolution.
- `02-root-priming.md` - the first ancestor, which is where minimisation starts.
- `06-advanced-cache` - where a warm cache turns the extra lookups back into none.
