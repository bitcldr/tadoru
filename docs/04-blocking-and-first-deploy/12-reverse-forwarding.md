# Reverse and Suffix Forwarding

Tracked in [#43](https://github.com/bitcldr/tadoru/issues/43).

## What

Sending some names to a resolver of the operator's choosing rather than out to the internet.

Two cases, and both are about the router. A forward suffix, so `home.lan` goes to the box that
knows the DHCP names. And the private reverse zones, so `dig -x 192.168.1.42` gets the router's
answer rather than the NXDOMAIN `11-first-deploy-safety.md` gives.

This is the stretch feature of phase 04. It can slip to phase 05 with the resolver, and
the last section says what that costs.

## Why

Until phase 15 this server does not run DHCP, so it does not know that `192.168.1.42` is the
kitchen tablet. The router does. Forwarding the names the router owns is the difference between a
house whose devices have names and a house where they have addresses.

The reverse direction is the one people notice. Every tool that prints a name for an
address asks a PTR question. A network where those all fail is harder to read than it was
before Tadoru arrived.

## Spec

The relevant document is
[RFC 6303](https://datatracker.ietf.org/doc/html/rfc6303), which is what
`11-first-deploy-safety.md` implements and what this feature overrides on purpose.

### A forwarder is a suffix and a destination

```toml
# blocking.toml holds the policy, and this is resolution, so it is server.toml.
[[forward]]
suffix = "home.lan"
to = ["192.168.1.1"]

[[forward]]
suffix = "1.168.192.in-addr.arpa"
to = ["192.168.1.1"]
```

A query whose name is inside a suffix goes to the addresses in `to` and nowhere else. The answer
is used as it comes back, cached like any other answer, and returned with the AA bit clear.

The longest matching suffix wins, so a forwarder for `1.168.192.in-addr.arpa` and one for
`in-addr.arpa` can both exist and the specific one decides.

`to` takes more than one address, and they are tried in the order the resolver's own policy tries
upstreams (`02-forwarder-and-cache/01-upstream-client.md`). A router that does not answer means
SERVFAIL for that suffix, and the log line names the forwarder rather than saying an upstream
failed.

### Four classes, in one order

A name is answered by the first class that covers it:

1. An operator's own zone (`10-local-zone-lite.md`).
2. A forwarder.
3. A built-in empty zone (`11-first-deploy-safety.md`).
4. The ordinary upstream list.

Review found the first draft using one zone lookup for classes 1 and 3, which cannot express that
order: a forwarder has to beat the built-in reverse zones and lose to an operator's own. So the two
kinds of zone are separate classes, and the lookup asks them in turn.

An operator's zone and a forwarder for the **same apex** is a refused revision, and the message names
both. Two answers for one name is a mistake somebody makes once.

ADR-067 narrows the next rule. A forwarder at or below a cut of an operator's zone is allowed, and it
answers the clients that have recursion. A client with recursion below a cut with no forwarder gets
the answer of the ordinary route. Every other client gets the referral of the cut
(`09-authoritative-zones/01-zone-lookup.md`).

A forwarder for a name **inside** an operator's zone is refused as well, unless a cut of that zone is
at or above its suffix. A zone holds every name below its apex until a cut delegates part of it away
(`10-local-zone-lite.md`). So a forwarder for `iot.home.arpa` under a zone for `home.arpa` is a
second answer for names the zone already answers. With an NS set at `iot.home.arpa` in the zone, the
names below it belong to the child, and the forwarder is accepted. `no_forward_lands_in_a_zone` in
`crates/config/src/cross_file.rs` asks `Zone::cut_at_or_above`. Phase 04 had no cuts, so this
paragraph refused every such forwarder until phase 09.

A forwarded query keeps the rules an ordinary one keeps. The recursion list of
`11-first-deploy-safety.md` applies, because asking a router on somebody's behalf is still work done
for them. A query with RD clear is not forwarded, because that client asked for no recursion at all.
Review found both missing.

### A forwarder that points at this server is refused

A destination that is one of this machine's own listening endpoints is refused. The comparison is the
whole endpoint, address and port, because `127.0.0.1:5300` and `127.0.0.1:53` are different servers
on one machine.

Where that check runs matters, and review found the first draft putting it in the wrong
place. `server.toml` is a shared file and the listeners are node-local
(`00-project/05-storage-layout.md`). A generation cannot be refused for naming an address
that is this node's own. The check therefore belongs in the preflight that runs before a
generation becomes current on **this** node. That is where
`03-config-store-and-api/04-command-write-path.md` already binds what a new generation
needs.

The check reads `forwarders` as well, and it read the `[[forward]]` entries alone. A `forwarders`
entry that is this node is the same loop with more through it: every name no zone and no suffix
covers goes to that list, so the server amplifies itself rather than one suffix. Found by review.

Neither list takes a wildcard or a port of zero, and that refusal is in shared validation rather
than in the preflight. `0.0.0.0` as a destination means this machine, which is the loop above in
another spelling, and port zero is nowhere at all. Both are wrong on every node, so the file is
where they are refused. Found by review.

One window stays open on purpose. A change that drops a listening address and names that same
address as a destination is a legal edit. The reload publishes the new policy before it stops the
old listener. So for that moment the server has a destination it still holds. Refusing the edit
instead means comparing against the listeners this node runs now, which forbids the change for ever
rather than for a moment. A query in that window comes back here and joins the resolution that sent
it, through request coalescing. So it waits out the deadline rather than multiplying. Found by
review.

What no check catches is a loop with one end elsewhere: a router that forwards `home.lan` back to
Tadoru, or a NAT rule that sends this server's own query back to it. The log says a forwarder timed
out, and the manual page says to look at the router.

Two spellings of one endpoint are one endpoint. `SocketAddr` equality reads a scope id and a flow
label as well, so `[::1%7]:5300` and `[::1]:5300` compared unequal, and
`[::ffff:127.0.0.1]:5300` reaches the socket `127.0.0.1:5300` holds. The comparison therefore reads
the address and the port alone, with an IPv4 address written as an IPv6 one turned back. Review found
a forward written either way walking past the check.

Both preflights run it. The server installs one that binds listeners, and the command line installs
one for a stopped server that binds nothing. A revision the command line activates has to be a
revision this node can start on. Review found `config apply` publishing one that the next start
refused, after reporting success. Neither belongs in shared validation, for the reason above.

### DNSSEC, and what phase 07 has to know

A forwarded private zone is unsigned data from a zone that does not exist in the public tree. A
validating resolver that treats it as bogus answers SERVFAIL for every name in it.

So a forwarder carries its own DNSSEC policy:

```toml
[[forward]]
suffix = "home.lan"
to = ["192.168.1.1"]
dnssec = "insecure"     # or "validate", which is the default
```

`insecure` means this suffix is not validated, because the operator says it is a local zone with no
chain to the root. `validate` is the default, so a forwarder to a resolver that serves public names
keeps its guarantees.

That is a setting rather than an automatic rule, and review was right to insist. Treating
every forwarded suffix as insecure turns off validation for a public signed suffix
somebody forwards for a different reason. A negative trust anchor ([RFC
7646](https://datatracker.ietf.org/doc/html/rfc7646)) is also a different mechanism. It is
a temporary answer to a broken chain rather than a permanent statement about a private
zone.

Phase 07 reads this setting rather than inventing a rule of its own.

### A note beside `insecure`, which phase 07 publishes

Superseded in part by ADR-051, from the design of `07-dnssec-validation/04-trust-anchors.md`. An
insecure forward is never a negative trust anchor. It states for good that a suffix has no chain to
the root, such as a private zone or a split horizon. So nothing is disclosed for it. Phase 07 sends
Extended DNS Error 33 for an entry of `[[negative_trust_anchor]]` alone, which has an end time as
RFC 7646 asks. The `note` below stays in the file and in the API, and no client gets it. The rest of
this section records the plan as it was.

The section above rules out an automatic negative trust anchor. One entry written by hand
is a different thing. `dnssec = "insecure"` on a name in the public tree is a negative
trust anchor, whatever it was written for. The operator turned validation off for a name
with a chain to the root, so answers for it stop being validated.

That is a decision worth saying out loud, and
[draft-farrokhi-dnsop-ede-nta](https://datatracker.ietf.org/doc/html/draft-farrokhi-dnsop-ede-nta)
is how it is said: Extended DNS Error 33, with text an operator wrote.

So a forwarder carries a `note`:

```toml
[[forward]]
suffix = "broken.example"
to = ["9.9.9.9"]
dnssec = "insecure"
note = "vendor DS mismatch, expected fixed in March"
```

This phase reads the note, bounds its length and carries it through the revision. Nothing
answers with it yet, because Extended DNS Errors arrive with validation in phase 07. The
key is here rather than there for one reason: the note belongs beside the setting it
explains, and an operator who turns validation off writes both in one edit.

The note reaches a client, so it is published text rather than a private one. The draft
asks an operator to keep it readable and to leave private information out. A refusal
cannot test that, so the manual page says it beside the setting.

### Rebinding protection, per forward

`rebind_protection` refuses an answer from outside that points at a private address
(`11-first-deploy-safety.md`). A forward to the router answers private addresses for every name the
router handed out. So the check refused every useful answer this feature can give. The first
end-to-end test found it: the router answered `192.168.1.42` and the client got SERVFAIL.

The first fix exempted every forwarded query. Review took that apart, and it was right on both
counts. Naming a resolver is not the same as writing a zone. A zone holds the operator's own
records, and a resolver relays records somebody else publishes. So forwarding a public suffix let any
name below it point a client at a machine on this network. The exemption also covered the whole
answer. One reply from the destination then carried a private address for any name at all, and
`resolver::cacheable` stored it under that name. A later direct query read it with nothing forwarded
and nothing checked.

What is built has two parts. `rebind_protection` is a key per forward, `true` unless the entry says
otherwise, so a forward is as guarded as the ordinary upstream list by default. And the exemption is
per record rather than per answer, so every name the exemption does not cover in the same answer is
still read.

One question decides whether a record's name is covered: is the forward that covers that name the one
that answered? A match means the answer came from the destination that name goes to. And an
operator declared that destination answers private addresses. A name outside the
suffix cannot match, so an answer from anywhere else carries no exemption. And `Forwards::for_name`
takes the longest match, so a nested forward keeps its own names whatever its own setting is.

Two narrower versions of that were wrong, and review found both. A suffix test alone exempted a name a
protected child covered, and the cache kept a private address the child refuses. Adding "and the
covering forward is unprotected" closed that and left a second. An unprotected parent still put a
cached address under an unprotected child's names, which is another destination's business.

So `Rebinding::inside` takes a predicate rather than a subtree. The answer needs a fact `core` does
not hold, because it has no forwards. `Policy::exempts` in `pipeline` is the rule, and the alias rule
of `11-first-deploy-safety.md` reads the same one.

The cost is a second line in the common case. A forward to a router needs `rebind_protection =
false` beside it, or every name under the suffix answers SERVFAIL. That is a loud failure with a log
line and a page in `manual/troubleshooting.md`, which is what a wrong default has to be. The
alternative was a default that silently weakened a public suffix, and the project already made that
call once: `dnssec` is a setting rather than an automatic rule for the same reason.

Exempting only a suffix that cannot exist on the public internet was also considered. `home.lan` is
an unregistered name rather than a reserved one, so that rule leaves the main case out. The test that
decides it is whether the root delegates the suffix, and that needs the recursive resolver phase 05
builds.

The exempt answer is cached, unlike an answer `rebind_allow` covers. That list is a one-name
exception, and storing the answer hands it to a client the exception was not written for. Here the
suffix is the exception, and every client reading it gets the same answer from the same destination.
A name outside the suffix never reaches the cache at all. The cache key
carries the flag, so turning protection back on leaves the entries taken while it was off behind.

### The cache and the generation

Answers from a forwarder go in the cache, in a part of the cache of that forward (ADR-178). The key
of an entry names the suffix of the forward, so a lookup of the ordinary route never reads what a
router said, and a lookup of the forward never reads what the ordinary route said about a name of
its suffix. That holds for every name of the answer, the target of an alias outside the suffix
included, and for a denial. Each forward keeps its own part from the next under it: a forward for
`home.lan` and one for `lab.home.lan` are two parts. Serve-stale, prefetch, the failure entries and
the tailored answers read and write the part of the route that asked. The cost is the suffix in each
key of a forward, and a public name that two routes reach held twice, inside the byte bound. A
cached alias of a forward no longer joins a target that the ordinary route holds: where the router
sent the alias without the data at its target, the next question misses, and the router is asked
again. The first version put the answers of a forward that does not validate in the shared part, so
they crossed routes. The cache key already moves with the upstream list. Two upstreams can answer
one name differently, so an answer from the old list is not an answer under the new one
(`03-config-store-and-api/07-hot-reload.md`).

The whole map from suffix to destination is part of that identity, not only the ordinary list. A
change to one forwarder therefore moves the generation, and the answers cached under the old map stop
being found. Nothing has to purge the cache, which is the property ADR-004 buys.

The map of queries in flight moves with it, for the reason the pipeline already gives about the
ordinary list: a waiter must not receive an answer that a different destination produced. Review
found the first draft leaving the in-flight map behind and the identity naming only the upstream
list.

### The stretch, and what slipping costs

Phase 04's scope control names this feature as the first thing to drop
(`00-phase.md`). What a house loses without it is one thing: names for the machines the router
knows about, until phase 15 makes this server the one that knows.

What it does not lose is safety. The private reverse zones still answer NXDOMAIN here rather than
leaking to the root, because that is `11-first-deploy-safety.md` and it does not depend on this.

So the honest order is: safety first, forwarding second, and a deploy with the second missing is a
deploy that works with addresses instead of names.

## Design

Crate `core` for the entries, crate `config` for the checks, and crate `pipeline` for the
routing step.

```rust
/// The forwards of one revision, in the order the file wrote them.
pub struct Forwards(Vec<Forward>);

impl Forwards {
    /// The forward for this name, and its place in the file, or `None` for the ordinary list.
    pub fn for_name(&self, name: &Name) -> Option<(usize, &Forward)>;
}

/// One suffix, and where the names inside it go.
pub struct Forward {
    suffix: Name<'static>,
    /// The first destination and the rest, so an entry with none cannot be built.
    first: SocketAddr,
    rest: Vec<SocketAddr>,
    /// `Insecure` holds the note, so a note on a forward that validates is unrepresentable.
    dnssec: Dnssec,
    rebind_protection: bool,
}
```

`Forwards` rather than the `Forwarders` this file first named. The `forwarders` setting of
`server.toml` already names the ordinary upstream list, and `Forwarder` inside `pipeline` is the
runtime value that holds health and latency. Three names one letter apart is one name too many, so
the type takes the word an operator writes, which is `[[forward]]`.

It lives in `core` for the reason `Recursion` does. `config` checks what an operator wrote,
`pipeline` asks which suffix a name is in, and neither crate can depend on the other. The entry
holds addresses rather than a `Forwarder`, because a `Forwarder` is a runtime value with health in
it and `core` has no runtime.

The set keeps the order of the file, and `for_name` takes the longest matching suffix rather than
the first. The first draft sorted the set by label count instead. Review found what that costs: an
entry's place in the file is the only thing a refusal about it can name, and a sort moves it. The
walk is the same one `zone::Zones::covering` does, over at most 32 entries.

`Forwarder` is the type the pipeline already builds for the ordinary upstream list, and it is private
to that crate today. Review found the first draft naming an `Upstreams` type that does not exist. So
this feature makes one `Forwarder` per suffix, built where the policy is built, and the type stays
inside `pipeline`.

One per suffix rather than one shared, because a `Forwarder` holds the health and the
latency of its own destinations. A router that is slow must not make a public upstream
look slow, and a shared value averages the two.

The routing step asks four questions in the order above, and `Policy::route` is the one place that
order is written. It answers with a `Route`: a zone, a forward with its client, or the ordinary list.
Two readers need it, which is why it is a value rather than a branch. The routing step needs to know
where to go. The policy step needs to know whether going there is work done for the client, and
`Route::asks_elsewhere` is that question.

The recursion list reads the same value, and that changed an answer feature 11 gave. A name a zone
covers used to pass the gate, because answering from a zone is data on this machine. A forward for a
reverse name takes the query off the machine, so the gate now closes for it. A client outside the
list asking a router through this server is REFUSED.

The alias walk reads the same value. A CNAME whose target a forward covers leaves the walk, even
where a zone this build serves holds that target. The chase then goes to the destination that
target's own suffix names, rather than to the ordinary list. The first draft asked
`Zones::covering` there and sent such a target into an empty served zone.

An answer of the ordinary list that holds an alias into the suffix and not its target goes on the
same way, where the ordinary route validates (ADR-179). An upstream resolver cannot see the zone
behind the router, so it stops at the alias, or denies the target. The server judges the alias,
asks the forward for the target, and joins the two. The check of rebinding reads the alias first, so an alias into a forward
with `rebind_protection = false` is still refused, and the forward is not asked.

`Forwarder` gains two names. `suffix` is what a log line says. A router that stops answering makes
every name under its suffix SERVFAIL, and a line without the suffix sends an operator to the wrong
upstream. `exempt` is the subtree an answer from this destination is read
against, and it is set only where the entry asked for that. It is half of the rule rather than the
rule: `Policy::exempts` also asks which forward covers each record's own name.

Each entry is stored beside the client built for it, rather than in a second list read by the same
index. Review found the pair able to drift apart without a sound.

One `Upstream` per destination address, rather than one holding them all. The resolver budgets its
attempts by upstream count and measures health per upstream, so a single one left every address past
the retry budget untried. Review found that `to = [a, b, c]` never reached `c`.

### The four classes come from a marker, and one lookup per class

`Zone` carries an `Origin`, which is `Operator` for a zone read from a file and `BuiltIn` for a
zone from `served`. `Zones::covering_in` answers for one class, and the query path asks the two
classes on either side of the forward. Both zone classes stay in one collection, because the set is
what has to commit and replace together.

`Zones::covering` keeps answering for a caller with no forward to place between the classes, and it
now reads the class before the length. That fixed a defect this slice found rather than made. An
operator's zone for `in-addr.arpa` is two labels, and the served zone for `10.in-addr.arpa` is
three. So the longest apex alone gave every name under `10.in-addr.arpa` to a zone with nothing in
it. The rule is that an operator's file wins wherever it covers a name, which
`11-first-deploy-safety.md` states and `manual/configuration.md` publishes.

`Shape` cannot stand in for the marker: the reverse zones and `home.arpa` are `Shape::Written`,
which is what an operator's zone is as well.

### Refusals this file did not list

A suffix has to be a name, and six more things are refused. The root, because `forwarders` is
already the list for every name, and two lists that both claim every name cannot both be the
answer. `localhost` and `invalid` with every name under them, because RFC 6761 sections 6.3 and
6.4 leave no room for an administrator there: a program that connects to `localhost` connects to
this machine, and a program reading a name under `invalid` is allowed to assume NXDOMAIN. `test`
is allowed, because section 6.2 says an administrator can configure it otherwise, and that closes
the open task `11-first-deploy-safety.md` left.

Then the counts. 32 entries per file, because every entry is a suffix test on every name no zone
covers. 8 addresses per entry, because each one is a health slot and a share of the socket budget.
And two entries with one suffix are refused, naming both positions, because that is two answers for
one name.

The note carries three rules of its own. Only on an entry that says `insecure`: a note says why
validation is off, and an entry that validates has nothing to explain. 255 bytes, which is a
sentence. And no control character, because the text reaches a log line now and a client later. A
line break in it makes one log line read as two.

The first of the three is the shape rather than a check. `Dnssec::Insecure` holds the note, and
`Dnssec::Validate` has nowhere to put one, so the pair cannot go wrong (ADR-011). `config` turns
that into the message, because a refusal has to name the file, the entry and the key. Review found
the note as a field beside the word, where `config` was the only thing keeping the two honest.

255 bytes is a policy cap rather than a promise that the text fits. The room depends on the whole
answer and on what the client advertised. RFC 8914 section 2 says to leave the extra text out
rather than cut the answer short. Phase 07 owns that. Review found the earlier claim that a short
bound always fits.

One thing an operator cannot do is set a `[[forward]]` through the JSON body of
`PATCH /api/server`. That body turns each value into TOML and refuses an object. So every array of
tables in these files is sent as file text instead. `[[source]]`, `[[client]]`, `[[group]]`
and `[[regex]]` all work that way today, so the new setting is consistent rather than special.
Review found it, and the task below records it.

The two refusals about a zone need both files, so they live in `config::cross_file` beside the
group and source checks. They read the operator's own zones rather than `Zones::covering`. A
forward that beats a zone this build serves itself is the point of the feature. `covering` reads
the whole set, so a served zone below an operator's zone answers instead and the refusal goes
missing.

`to` takes the encrypted forms of `forwarders` since `09-authoritative-zones/07-zone-types.md`
(ADR-072). One forward holds plain destinations or encrypted ones, and 8 addresses in all.

## Tasks

- [x] `[[forward]]` in `server.toml` with `suffix`, `to`, `dnssec` and `note`, with rows in
      `manual/configuration.md`.
- [x] `Forwards` and `for_name`, in file order, with the longest matching suffix winning at the
      lookup.
- [x] The suffix refusals of the file alone: the root, `localhost`, `invalid`, two entries with one
      suffix, and both counts.
- [x] `Origin` on a zone, so the set says which zones an operator wrote and which this build
      serves. `Zones::covering_in` asks for one class, and `Zones::covering` reads the class before
      the apex length.
- [x] The rebinding exemption asked per record rather than per destination. One question now: is the
      forward that covers a record's own name the one that answered? Then the answer came from the
      destination that name goes to, and an operator declared that destination answers private
      addresses. A nested forward keeps its own names, because `Forwards::for_name`
      takes the longest match.
      `Rebinding::inside` takes a predicate rather than a suffix, because the answer needs a fact
      `core` does not hold: it has no forwards. `Policy::exempts` is the rule, and the alias rule of
      `11-first-deploy-safety.md` reads the same one.
      Two narrower versions were wrong and review found both. A suffix test alone exempted a name a
      protected child covered. Adding "and the covering forward is unprotected" left an unprotected
      parent able to fill the cache for an unprotected child's names. Three tests hold it. The protected child and the unprotected one.
      A rewrite owned by the child's own name. And the parent's own names still exempt, because the
      first two pass on a rule that exempts nothing.
- [x] `[[forward]]` through the JSON body of `PATCH /api/server`, which needs that body to write a
      table. Every array of tables is file text today, so this is one change for seven settings and
      not this feature's own. `03-config-store-and-api/09-http-api.md` owns the shape of that body, and
      the task is on its list. Done there: a `PATCH` takes an array of tables and writes it as
      `[[forward]]` blocks, ticked in `09-http-api.md` and in `10-web-console/03-settings-forms.md`.
- [x] One `Forwarder` per suffix, with its own health and latency state, inside `pipeline`. A
      reload keeps the health of a suffix whose destinations did not change, matched by suffix
      rather than by place in the file.
- [x] The four classes in order: an operator's zone, a forwarder, a built-in empty zone, the ordinary
      list. `Policy::route` is the one place the order is written.
- [x] The two refusals: a forwarder for an apex a zone already holds, and a forwarder for a name
      inside a zone.
- [x] The recursion list and the RD bit honored for a forwarded query.
- [x] The self-loop check reads `forwarders` and the `[[forward]]` destinations. It read the
      second alone, and an entry in the first is the same loop with every unanswerable name in
      it. A wildcard and a port of zero are refused in shared validation, because they are
      wrong on every node.
- [x] The self-loop check, comparing whole endpoints, in the node-local preflight rather than in
      shared validation. `config::cross_file::no_forward_points_here` is the check.
      `node_refusals` in the binary is where the preflight calls it, beside the `api_listen` refusal
      that is node-local for the same reason. Both preflights run it: the one the server installs,
      and the one the command line installs for a stopped server. Review found the second missing,
      so `config apply` published a revision the next start refused and said the change went
      through.
- [x] The suffix-to-destination map in the cache identity, with `rebind_protection` in the key and
      the order of the entries out of it. The in-flight map already moves with every reload, because
      one map per policy is what that step does.
- [x] `dnssec` per forward, defaulting to `validate`, checked and carried in the revision.
- [x] `dnssec` and `note` on the policy the pipeline runs, read through `Policy::forward_for`,
      which is where phase 07 reads them.
- [x] `note` per forward, bounded at 255 bytes, refused for a control character, and refused on an
      entry that validates. Phase 07 publishes it as Extended DNS Error 33 (needs Extended DNS
      Errors from `07-dnssec-validation/00-phase.md`).
- [x] SERVFAIL for a suffix whose destinations do not answer, with the suffix named in the log.
- [x] `manual/configuration.md` gains the forward settings, and every refusal a suffix can earn.
- [x] `manual/troubleshooting.md` gains the timeout an operator meets where the router is the
      problem.
- [x] `rebind_protection` per forward, on unless the entry says otherwise, exempting the names of
      that suffix alone. The first end-to-end test found the need for it, and review found the first
      fix too wide in two ways.
- [x] One `Upstream` per destination address, so every address is tried and each is measured.
- [x] The RA bit set for a server that forwards a suffix and names no `forwarders`.
- [x] An answer cached for a name under a `[[forward]]` suffix by another route. The cache was
      keyed by name, and one route could store records for a name under a suffix: an upstream's or
      the walk's alias chain can reach into it. A later query under that suffix routed to the
      forward and read the cache first, so it was answered from the other route's view. The
      reverse held as well: a router's alias to a public name, with an address or a denial there,
      answered every client of the ordinary route, and a validating server served that set
      unchecked. What was built (ADR-178): every forward has a part of the cache of its own,
      `PartRoute::Forward(suffix)`, at epoch 0 where it does not validate, so each route reads only
      what it wrote. The snapshot holds the part of each forward, in version 5, and refuses a file
      of version 4, whose shared part mixed them. Review of the recursive mode found it, and it
      predates that mode. The plan pass found the downgrade.

## Testing

- **A name in a forwarded suffix goes to its forwarder** and nowhere else. Point the ordinary upstream
  at a server that fails the test on any question at all.
- **The longest suffix wins**, with two forwarders that both match.
- **The four classes hold their order.** An operator's zone beats a forwarder, a forwarder beats the
  built-in reverse zone, and the ordinary list answers what nothing else covers.
- **Both refusals refuse.** A forwarder for a zone's own apex, and one for a name inside a zone, each
  naming both sides.
- **A client outside the recursion list is refused for a forwarded name**, and a query with RD clear
  is not forwarded.
- **A forwarder pointing at this server is refused**, comparing address and port. The refusal comes
  from the preflight on this node rather than from shared validation.
- **A slow router does not slow a public upstream.** Two suffixes, one slow destination, and the
  latency of the other is unchanged.
- **A forwarder that does not answer is SERVFAIL**, and the log names it.
- **Changing a forwarder moves the cache generation**, and a query in flight under the old map is not
  answered from the new one.
- **An answer from a forwarder has the AA bit clear**, because this server is not authoritative for
  it.
- **`dnssec = "insecure"` is carried through to the resolver's policy**, which phase 07 reads. This
  phase asserts the value reaches it rather than what validation does with it.
- **A `note` reaches the policy too**, with the same assertion, and a note past the length
  bound is a refused revision.
- **`dig` against a running server:**

```bash
# A name the router owns.
dig @127.0.0.1 tablet.home.lan A +short

# The reverse, from the router rather than from the built-in zone.
dig @127.0.0.1 -x 192.168.1.42 +short
```

## References

- `11-first-deploy-safety.md` - the locally served zones this overrides.
- `10-local-zone-lite.md` - the zones that beat a forwarder.
- `02-forwarder-and-cache/01-upstream-client.md` - the client a forwarded query uses.
- `03-config-store-and-api/07-hot-reload.md` - the cache generation a forwarder takes part in.
- `00-phase.md` - the scope control that names this feature as the first to drop.
- [RFC 6303](https://datatracker.ietf.org/doc/html/rfc6303) - the locally served zones, and what
  overriding them means.
- [RFC 7646](https://datatracker.ietf.org/doc/html/rfc7646) - negative trust anchors, which
  `dnssec = "insecure"` on a public name is one of.
- [draft-farrokhi-dnsop-ede-nta](https://datatracker.ietf.org/doc/html/draft-farrokhi-dnsop-ede-nta) -
  the Extended DNS Error that discloses one, and the text the `note` carries.
