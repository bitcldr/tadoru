# Zone Types

Tracked in [#190](https://github.com/bitcldr/tadoru/issues/190).

## What

What `zone.toml` says about a zone, and the routes and commands that manage zones. A zone has a kind:

- `primary`: the records are here, in `records.zone`. This is the zone of phase 04.
- `stub`: the zone is somewhere else, and this server knows its name servers. A name under it is
  resolved by asking those servers. The servers are learned from primaries of the zone, or written by
  the operator as a static stub (ADR-072).

A conditional forwarder, in the words of the reference server, is a `[[forward]]` here. This file lets
`[[forward]]` take the encrypted destinations that `forwarders` already takes.

A zone can be turned off without being deleted, and so can one record. The API gains the zone routes
that phase 03 planned. The portal and a script can then create a zone, change its records and delete
it.

## Why

A stub zone answers a need that a homelab meets: an internal domain served by another server, such
as an Active Directory domain or a lab, whose servers change. A `[[forward]]` names fixed addresses,
and a stub follows the NS set of the zone.

The API routes close a gap that phase 03 left open on purpose: `/api/zones` waited for the phase that
owns zones (`03-config-store-and-api/09-http-api.md`). Until they exist, the portal cannot edit a
zone, and the admin portal list of gaps carries this as a blocker.

Turning a zone or a record off is a test that every operator runs: does the network still work
without it. A delete loses the record, and an operator who wants it back must remember it.

## Spec

No RFC defines kinds of zones. A stub zone follows BIND and the reference server: it holds the SOA, the NS set
of the apex and the addresses of the servers. It refreshes them on the timers of the SOA, as a
secondary does ([RFC 1034](https://datatracker.ietf.org/doc/html/rfc1034) section 4.3.5):

- **refresh**: how long the copy is good before the server asks the primary again.
- **retry**: how long to wait after a failed refresh.
- **expire**: how long the copy stays usable without a successful refresh.

A stub zone is not authoritative. Its data is a starting point for resolution, and the server never
answers a question with the AA bit from it.

## Design

### `zone.toml`

```toml
name = "corp.example"
kind = "stub"            # "primary" or "stub". "secondary" is refused until phase 12
enabled = true           # false: the zone is checked and not served

# For a stub, one of the two:
primaries = ["10.0.0.53", "[2001:db8::53]:53"]   # learned from these servers
# or the NS set and the addresses in records.zone: a static stub

dnssec = "validate"      # or "insecure", as in [[forward]]
rebind_protection = true # as in [[forward]]
```

The keys of other files follow in their own features: `[update]` in `05-dynamic-updates.md`,
`query_from` in `08-zone-defaults.md`, transfers in phase 12, signing in phase 13. `config` refuses a
key that it does not know, as it does today.

### Primary

The zone of phase 04, with the lookup of `01-zone-lookup.md`. Wildcard names, which the reference server lists
as a feature of its own, exist since ADR-056.

### Stub (ADR-072)

**Learned.** With `primaries`, the server asks a primary for the SOA of the apex and then for the NS
set. Then it asks for the addresses of each server inside the zone. It asks the next primary where
one fails. The addresses of a server outside the zone come from the ordinary path. The result goes
to `STATE_ROOT/zones/<zone-id>/stub.zone` through `config::learned_stubs`: a temporary file,
`fsync`, rename, and a sync of the directory. Each directory that the write makes is synced, and so
is the directory after a delete. Its first line is a comment with the time of the refresh, the
timers of that SOA and the primaries that the servers came from: `;refreshed=<time> refresh=<s>
retry=<s> expire=<s> primaries=<address>,...`. A start loads the file, so a restart does not wait
for a primary. A file past its expire at the start is loaded as expired, and a file without the line
is not loaded. A file of other primaries than the stub has now is not loaded, and it is deleted. An
edit, a restore or a zone made again while the server was stopped can leave such a file. The start
also deletes the `stub.zone` of each zone that is no learned stub of the revision.

The time is in the one form `YYYY-MM-DDTHH:MM:SSZ` of RFC 3339, in UTC and in whole seconds, with no
leap second. The fields come in that order, each number of seconds without a leading zero. The
primaries are one to eight addresses with their ports, sorted, each once, and joined by commas, and
nothing follows them. The time of a refresh is kept between 1970 and 9999-12-31T23:59:59Z, the last
moment that the line can write. The rest of the file follows the rules of the `records.zone` of a
static stub, with every name whole and the lifetimes 0. The reader gives the body to the reader of a
static stub with the first line blank, so a refusal names its line of `stub.zone`. A file is not
loaded if its first line is missing, does not read, holds a timer outside its bounds, or holds its
primaries in another form. A refresh never writes such a timer. `zone::LearnedStub::read` and
`to_text` read and write the file, and a text reads back to an equal stub.

The timers come from the SOA of the primary, held between bounds. Refresh is between 5 minutes and
one day. Retry is between 1 minute and one hour, and at most the refresh. Expire is between the
refresh and four weeks. RFC 1034 sets no upper bound on expire. Past four weeks, servers that no
refresh confirmed are likely gone or moved, and a walk that asks them only waits on timeouts. Four
weeks is the top of the common range of the SOA expire. `zone::StubTimers` holds the timers.

A stub is fresh within the refresh of its last refresh, due past it, and expired past the expire. A
refresh time later than the clock, after the clock moved back, is due at once and not expired. The
servers are as good as before, and only the time is wrong. `zone::LearnedStub::state` gives the
state.

A refresh asks one primary, with recursion clear. It asks for the SOA of the apex, then the NS set,
then A and AAAA of each server inside the zone, in the order of the NS set. Every reply comes from
that primary, so a failure at any step ends the refresh, and the next primary is asked from the
start. A reply must be a NOERROR answer to the question, not truncated, and have the AA bit, because
a primary answers for its own zone. Its answer records must be of the asked owner, type and class.
The NS set holds one to eight servers, with eight addresses at most for each, and a repeated record
counts once. An address question answered with NXDOMAIN and the AA bit gives no address. So does a
referral: no AA bit, no SOA, and an NS set at a cut below the apex, at or above the server. No glue
of a referral is taken, and any other reply without the AA bit ends the refresh. The servers then
meet the rules of a static stub. `zone::Learning` holds the exchange, without IO. The caller checks
the ID, the source and the transport of each reply. A stub past its expire answers SERVFAIL with
extended error 22 (No Reachable Authority) to the walk until a refresh succeeds, because its servers
can be gone. As built, the expire is part of `resolver::StubWalk` (`with_expires`). Past it, the
walk of the stub, a lookup through it from another walk, the questions of a chain and the probe of a
server ask nobody. The walk checks the expire before it starts and again after it ends, whatever it
gave, so a walk under way when the expire passed answers nobody. `IterationError::StubExpired` is
not counted as a failure of the network. A chain question whose route is a learned stub past its
expire has nobody to ask either, so an answer that needs it is SERVFAIL with code 22, and the probe
of a negative trust anchor there is `failed`. The expire touches only the clients that take the
walk. A client without recursion gets the answer of the route below, expired or not.

As built, the refresh task is in the binary (`tadoru/src/learned.rs`), and it follows each revision.
Each stub that is on and has `primaries` is refreshed when its timers say. With nothing learned it
is due at once. After a refresh it is due at the end of the refresh timer. After a failure it waits
the retry, or the shortest retry where it holds nothing. Each start refreshes every stub at once, so
a restart does not serve old servers for a whole refresh while a primary answers.

A question with no reply is asked three times at most, each copy within `upstream_timeout_ms`,
before the next primary. One refresh takes one minute at most, and four run at once at most, so
stalled primaries do not hold up a new stub. With four refreshes under way, the task waits for one
of them to end. A stub whose old file waits for its delete is due only at the retry. A revision
rebuilds the list of what is due. A failure later than the clock counts as one now, and the task
reads the wall clock again at least every five minutes. The client is the one of the walk, built
again for each revision from `upstream_timeout_ms` of `server.toml`, `outbound_addresses` and
`exclude_ports` of `node.toml`, and the socket budget and case marks of the run.

With the revision held still, a refresh checks that the revision still holds the stub with the same
apex and the same set of primaries. Only then does it write `stub.zone` and put the servers in
force, so a refresh that a revision overtook leaves no file and changes nothing. A crash after the
rename starts on the new servers. A failed refresh keeps what the stub held. A stub that leaves the
revision, or whose apex or primaries change, loses its `stub.zone` and then its servers. The servers
go only after the delete worked, and a delete that fails is tried again every minute, with no
refresh until then. A stub with `enabled = false` keeps its file and its servers, and it is neither
refreshed nor routed until it is on again.

Each commit of the start loads the files of its revision before the pipeline reloads: a command that
the recovery finishes, the reconcile of the files, and the publish of the replay of the journals. So
no revision of the start is served without them. The task then takes over from the stubs of the last
commit.

**Static.** Without `primaries`, `records.zone` holds the NS set of the apex and the addresses of the
servers, and nothing else. It needs no SOA, and it never refreshes. Every record is inside the zone.
The file names one to eight servers, with eight addresses at most for each. No server is under
`localhost`, because that name is this machine. A server inside the zone is reached by its address
in the file alone, because its name resolves through the stub itself. A server outside the zone has
no address in the file, because a master file holds no name outside its zone.

One server at least is reachable: inside the zone with an address, or outside it. Each further
server inside the zone without an address is a warning. A static stub reads no `$INCLUDE`, no `;off`
line and no ANAME, and no other `*.zone` file sits beside `records.zone`. Its lines and lifetimes
read as in any master file, and the lifetimes are not kept. `zone::StubServers::read` reads it, and
each refusal of a record names its line. `config` reads it with the zones of the set, and the stub
is served.

A zone with `primaries` and a `records.zone` is refused, because the server reads only one of the two.

**The route.** A stub is an operator's zone in the order of `12-reverse-forwarding.md`. The longest
apex wins between a primary, a stub and a forward. A stub at or below a cut of a primary zone is
allowed. A stub at a name that a primary holds as data is refused (ADR-067). A stub and a
`[[forward]]` for one apex are refused.

The walk of `resolver` resolves a question under a stub for a client that has recursion and sets RD.
The walk starts at the servers of the stub rather than at the root. Every other client gets one of
two answers:

- A stub at or below a cut of a primary zone: the referral of that cut, as ADR-067 promises. The
  route asks the parent zone before it answers REFUSED.
- A stub with no primary zone above it: REFUSED, because this server holds no data of the zone to
  answer with.

As built, `Policy::route` reads the stubs after the zones of the operator, through
`Policy::elsewhere`. That gives the stub or the `[[forward]]` of the longest apex that covers the
name. The zones this build serves come next, and then the ordinary route. The step of a cut asks
`Policy::elsewhere` too, so a recursive client below a cut reaches a stub at, below or above the
cut. Each stub that is on gets a `StubRoute` in the policy. Its client walks from the servers of the
stub with `RouteWalk::Stub`, made from `Settings::stub_base`. A client with RD clear under a stub
with no primary zone above it gets REFUSED with extended error 20 (Not Authoritative), and the cache
is not read for that client. A stub with no servers to start at, such as a learned stub before its
first refresh, answers SERVFAIL with extended error 22 (No Reachable Authority), also behind an
alias that leads into it. A reload keeps the delegation store of a stub whose servers stay the
same. `Policy::offers_recursion` counts the stubs, so a server whose only route is a stub sets RA.

The walk of a stub stops at an alias that leaves the stub, with the chain so far. The pipeline
chases the target of that alias on the route of the target's own name. A zone of this server answers
a target that it holds. A forward, another stub or the ordinary route answers any other target. The
chase reads the chain of each answer it gets, a denial included, and cuts it at the first name of
another route: a name outside the stub that answered, or a name of a stub or a forward that the
route does not serve. It goes on from that name on its own route. A name of a zone of this server in
an answer from outside is left to the checks that read such an answer, the stopped zones and the
check of rebinding. The answer that a client with CD set reads stops at the same name. The steps of
a chase are counted across every route, the steps in a zone of this server included: a CNAME is one
step, and a DNAME with the CNAME made from it is one step. A chase that meets a name it passed, or
that takes more steps than the bound of a chain, answers SERVFAIL before it takes the data at its
end. Where the route of the target has nobody to ask, the chain of a stub answers SERVFAIL with
extended error 22 (No Reachable Authority), even after a zone of this server on the way. The aliases
of a zone of this server stand as its answer. An alias is followed only where the type asked does
not match it, so a question for ANY or CNAME gets the alias itself (RFC 1034 section 4.3.2). The AA
bit stays clear for a name under a stub, whoever answers the target. The chain at which a stub walk
stopped is no answer to the question, so the cache does not take it as one. The route of a stub is
in the cache key. The route of a stub still caches only the names under its apex, and every other
route caches no name of a stub. A forward caches as `12-reverse-forwarding.md` records. A stub with its
protection on reads an alias from the stub into a zone of this server as an alias from outside, and
one with its protection off lets it pass (below).

**The walk from a stub.** `resolver::StubWalk::new(base, start, outside)` builds the walk of one stub route
from the settings of the walk of the server, and `StubWalk::resolve` walks a name of the stub. The
start, a `StubStart`, holds the NS set of the apex and the addresses that the stub knows. A start
with no server, a server named twice, or an address of a server outside the stub is refused. The start is pinned, as the static stub of BIND is: the walk writes nothing at the
apex, so no NS set that a server of the stub gives replaces it. Where the store loses the start, the
walk reads it from the start itself. The start lives for `START_LIFE`, one day, before the walk puts
it back.

The store of a route is its own, one shard of 512 KiB, and the cuts below the stub stay in it. The
walk of a stub reads and writes no answer cache, and it judges no signature itself. Where the stub
has `dnssec = "validate"`, the walk sets DO and CD on every query, so the route can judge its replies
(`StubWalk::with_dnssec`). Where the stub is `insecure`, the walk sends the DO and CD bits of the
client as they are, as an `insecure` forward does. It never primes the root. A name
outside the stub ends in `IterationError::OutsideStub`. An alias from inside the stub to a name
outside it ends the walk with the chain so far, for the caller to chase on the route of that name. 

A server of the stub whose name is outside it gets its address from the ordinary route,
`resolver::stub::Outside`: the walk from the root in recursive mode, and `forwarders` in forward
mode. That route asks about no private name of this server. A private name is a name at or below
the apex of a zone that is on, of an operator or of this build, the suffix of a `[[forward]]`, or
the apex of a stub that is on, this stub included. A zone or a stub that is off sends its names to
the next class, so it hides nothing. The public root and the plain forwarders must not hear a
private name. So a server named under one takes the route of its name
(`resolver::stub::PrivateRoute`): the addresses that a zone of the operator holds, the forwarders of
a `[[forward]]`, or the walk of another stub, which takes no such route of its own. The addresses of
a zone follow the family mode: IPv6 first where it is preferred, and with both families on, IPv6
only where IPv4 has no address. Below a cut of a zone, the stub or the forward that covers the name
comes first, then a zone of this build at or below the cut, and the glue of the cut only where none
does. Each policy builds the routes, and a publish of zones reads them again. The fence of private
names stays, because only a revision turns a zone on or off. An address from a validating forward
or from an inner stub is not validated, as on the ordinary route. A walk with no ordinary route has
no `Outside`, so it drops these routes, and such a server is passed over. A server met at a cut
that the walk learns below the stub, or in the lookup of another stub, takes no route of its own.
It is passed over where its name is private, and its health is not marked. The walk from the root follows no alias for a server, and it asks about no
private name on its way. A server named by an alias gets no address (RFC 2181 section 10.3). In
forward mode, a failure reply gives no address, and a full socket budget ends the walk. The lookup
reserves and charges every attempt of the forwarders against the bounds of the walk of the stub,
and no store keeps the address. Without an ordinary route, or with forwarders that have no
upstream, a server outside the stub is passed over, and a start of such servers alone is refused.

`zone::Stubs` holds the stub zones of a revision beside its zones, 32 at most, and
`Stubs::covering` gives the longest stub apex at or above a name, with a stub that is off passed
over. A stub at the root or at a reserved name, a stub whose servers name another apex, two stubs
at one apex, a stub at the apex of a zone of the operator, and a stub inside such a zone at no cut
of it are refused. A stub at or below a cut is allowed.

As built, `config::zones::stubs_in` reads the stub zones of a set with their rules, once each, and
`Stubs::without_zones` checks them against each other. `Stubs::check_against` checks them against
the zones in `cross_file::check_zones`, on every set as it is served: the check of an update, the
replay at a start, the check of a generation and a remake. So an RFC 2136 update or an API record
change that deletes the cut over a stub is refused, and a cut that an update added holds a stub. A
restore checks the generations of its history without that rule, and a rollback runs it against the
zones as served at its time. `cross_file::check_stubs` refuses a `[[forward]]` at the apex of a stub
that is on.

A `[[forward]]` can sit at such a cut too. So the check of a generation of the history
(`cross_file::check_history`) passes a forward below the name of a zone where the files of the zone
lack a cut at or above it, and still refuses one at the name of a zone, because no update moves the
name of a zone. The other checks of the zones run on every zone at its files, as for the newest
generation: the ANAMEs of the zone that the forward is in, and the chains of other zones that enter
it. The stub zones and the rule of an ANAME that reads `node.toml` are left out, as before. Review
found the first design, which held the zone of the forward by its name and so dropped its checks. A
rollback to such a generation checks the whole generation against the zones as they are then, and
can refuse it, because the archive carries no journal.

`check_zones` also refuses a static stub that is on with no server that this server can ask. A
server inside it needs an address in a family in use, IPv4 alone where `ipv6` is off. A server
outside it needs recursion or an upstream, and a route of its name that gives an address: a
`[[forward]]`, the ordinary route, a zone of this server that holds an address for it, or a stub
whose own walk can start with no route of a private name. The walk of a stub that a server of
another stub is named under takes no route of a private name, so two stubs named inside each other
are refused. A stopped zone counts. A static stub, and a learned refresh, refuse an address that the
walk never asks, by `dns_proto::ip_net::sendable`. The primaries of a learned stub take no such
rule. A primary is asked as the destination of a `[[forward]]` is, so a name server on this machine,
such as `127.0.0.1:5353`, can be one.

The delegations that the walk learns below a stub stay in a store of that route. They never enter the
public tree, because a private `corp.example` and a public one are different zones. This is the
route key of ADR-049, applied to delegations.

The answers follow the same rule. The cache key of an answer under a stub carries the route of the
stub. So does the key of every alias that its chase stores. A lookup under the stub reads entries
of its route alone, and the public route never reads them. Every forward has a part of its own as
well (ADR-178): at its trust epoch where it validates, below, because its answers rest on the DS set
of the route above it, and at epoch 0 where it does not. The first version gave a forward that does
not validate the shared part, and an answer crossed routes under a suffix
(`12-reverse-forwarding.md`). The cache snapshot of `06-advanced-cache/03-persistent-cache.md` gives
each name block a route byte for the part of a forward, and leaves the entries of a stub route out.
They come back after a restart through the walk.

As built, `CacheKey` holds the route of its part, a `tadoru_core::PartRoute`: the shared part, the
apex of the stub whose route answered, or the suffix of a forward, with the trust epoch of the
route. A write names its part of the cache, a `tadoru_core::Partition`: the generation, the
route and the epoch. `Forwarder::partition` gives the part of each route, and every read and write
of the route uses it. `resolver::assemble` reads a whole chain in the part of the route of the
question. So a cached public alias is not joined with the set that a stub put in the cache for its
target. A flush reaches every part, and the cuts that the walk of each stub learned
(`Policy::delegation_stores`). Each stub walk carries the flushes of the service, so a referral in
flight across a flush writes no cut back.

The scoped store of tailored answers takes no answer that holds a set of a name of another route.
`Policy::caches_at` keeps such a set out of the plain cache in the same way. The address in that
answer still goes to the client, because an answer of the ordinary route that leads into a protected
stub reads as the outside (below, "Rebinding").

The browse of the cache API reads a name in the part of the cache of its route, as a query reads
it (`DnsService::survey`, `Policy::stub_of`). A name at or below a cut of a zone of this server goes
on past the cut, as a recursive query does. For a name that a stub routes, the browse reads the part
of the stub at its trust epoch: the entries at the name, the denial above it up to the apex of the
stub, and the cut at the name from the store of the walk of the stub. The walk holds the apex as a
cut, so a denial at the apex answers no name below it, in the browse as in the walk. The answer
names the apex in `stub`. Each entry names its part too, because the route depends on the type: at
the apex of a stub, a DS question goes to the route above it, and the DS entry comes from that part.
A stub without servers keeps its trust epoch, so the entries of the epoch before count as older.

The names below a name and the totals read the shared part and the part of each stub and of each
forward at its trust epoch, and the cuts of every walk (`Policy::delegation_stores`). The
totals count each owner name and each cut name once, and the bytes stay those of the whole cache,
which the memory bound holds. A name of an older generation, or of an older trust epoch of a stub or
a forward, counts as older, and so does a zone of spans. The parts shown are hashed by the apex of
their stub and by the suffix of their forward, so a key is held to its part in one lookup while a
shard is read. A name of a forward is read in the part of the forward, whether it validates or
not, and the answer names the forward in `forward`. The browse shows the private names of a stub
to a viewer. With `store_names` off it names neither the apex of a stub nor the servers of a cut.

The spans of aggressive NSEC (ADR-049) are keyed by zone and `Via`. `Via` has three variants:
`Upstream`, `Forward(suffix, epoch)` and `Stub(apex, epoch)`. A forward that does not validate keeps
epoch 0. Without the third, a span that the public root proves
for `local.` answers NXDOMAIN for `_ldap._tcp.dc._msdcs.corp.local`. That name sits under a stub of
an Active Directory domain, and its domain controllers never hear the question.

As built, `Forwarder::via` gives `Via::Stub(apex, epoch)` for the walk of a stub, so a stub and a
forward at one apex keep two zones of spans. The read of the spans also stops at the apex of the
stub, which its walk holds as a cut.

The part of the cache of a stub and its spans carry the trust epoch of the stub. The epoch moves
where the stub gets a new chain store. That is a reload that renews its chain, or a change of the
route above its apex between a zone of this server, a route with nobody to ask and a route with a
chain store. An answer or a span proved under an old epoch is never read under the new one, even one
that lands after the reload. Such entries stay until their lifetime ends or the cache evicts them. A
builder keeps the epochs, and two starts with the same servers in another order are one start.

A validating forward has a trust epoch, as a stub has (ADR-153). Its answers, failure holds and
tailored answers sit in a part of the cache of its own, keyed by its suffix and its epoch
(`PartRoute::Forward`), and its spans carry the same epoch (`Via::Forward(suffix, epoch)`). A
forward that does not validate keeps its answers in a part of its own at epoch 0, because no DS set
decides them (ADR-178). The epoch moves where the forward gets a new chain store. `renew_chains`
gives one where the DS question at its suffix goes to another place: a zone of this server, nobody,
or a route with another chain store. The routes are read outer first, so a route above whose servers
changed, such as a learned stub after a refresh, has a new store of its own first, and the forward
below it follows. A build gives one where it does not keep the store of the forward
(`forward_epoch`). Each new epoch, of a forward and of a stub, comes from the cache
(`Cache::next_epoch`), above the epoch of the route and above every epoch that the cache gave, and
never 0 again. So two services built from one over its cache, each with a new store, never share an
epoch, as they never share a generation. Review found both given the epoch after the one they were
built from (FW1-001). Past the last epoch, `u64::MAX`, the cache gives none, and the build goes to a
generation that the cache gives anew, where every part is new (FW2-002). A cache given to a built
service (`with_cache`) builds its policy again under a generation of the new cache, so two services
built apart and given one cache share no part (FW2-001). An answer or a span of an old epoch is
never read under the new one, even one that a resolution of the old policy writes after the reload,
and the rest of the cache stays. Review found a flush after the store unsafe, because the new policy
was in force before the flush ran, so the epoch, and not a flush, keeps the old answers unread.

`AnswerIdentity` still holds the route of the DS question above each validating `[[forward]]`, and
above each route that question goes to, up to the ordinary route (`Policy::routes_above`). That
route is a zone of this server, nobody, the ordinary route, a forward by its suffix, or a stub with
its servers. The list comes from the routes built, because a learned stub has its servers from its
last refresh. A snapshot of other routes above does not load. The running server moves no
generation for the list any more: the epoch of the forward does the work. The snapshot holds the
part of each forward at its epoch, and a load files it in the part of the same forward at the epoch
of the new process (`06-advanced-cache/03-persistent-cache.md`). Version 4 held the part of each
validating forward alone, and version 5 holds every forward (ADR-178). The part
holds every name of the answers of the forward, an alias out of its suffix and its target included,
so a name of the part can be outside the suffix (FN1-001). Before the
epoch, a learned stub above a validating forward cost a cold cache at each refresh that brought
other servers (review FE2-003, a cost the maintainer accepted). The epoch takes that cost away.

The servers of a learned stub change with no revision, through `DnsService::reload_learned_stubs`,
one swap of the policy inside `Live::while_current`. The generation of the cache stays where no
validating forward sits inside the stub, so the epoch alone keeps the answers of the old servers
unread, whether or not the stub validates. Where one sits inside it, the forward gets a new chain
store and a new epoch of its own, because its answers rest on the DS set of the servers before, and
the rest of the cache stays. The epoch of the stub also moves where the start of the walk changes. The epoch belongs to the route, so it keeps
rising across a time when the stub has no servers to start at. Where the epoch of a stub moves, the
policy gets a new table of questions in flight, so no question joins a flight to the servers before.

The cache moves its generation where a forward or a stub changes `rebind_protection` or `dnssec`
(`Policy::cache_generation_after`, through `AnswerIdentity` in `crates/pipeline/src/identity.rs`).
As built, `AnswerIdentity` holds each stub that is on: the apex, the static servers with their
addresses or the primaries of a learned stub, `rebind_protection` and the `dnssec` word, sorted by
apex. A stub with no rule counts with the defaults of a `[[forward]]`. Another server, another rule,
or a stub turned on or off moves the generation. So no answer, tailored answer, stale entry, failure
hold or span of the stub as it was answers for it as it is. `AnswerIdentity` moved to form 5 for
the stubs, and to form 6 for the routes above the validating forwards, so the first start of each
build refused the snapshot before it once. The snapshot itself went to version 4 (ADR-153), and
then to version 5 for the part of every forward (ADR-178). Only the walk from the root writes the
store of tailored answers, so a stub route stores none.

A server in forward mode has no walk from the root. It builds the walk for the stub zones alone,
`pipeline::WalkBase::Stubs`, with the client, the bounds and the family of the walk from the root,
and no root hints. That walk never goes above the apex of a stub, so it never primes.
`Settings::walk` holds one of the two walks, and `Settings::stub_base` gives the one that the stub
zones are bound to. A reload keeps what the walk before it measured of the servers, in either mode.
Its minimisation mode and its subnet exclusions are part of `AnswerIdentity`, as those of the walk
from the root are.

A stub is a route that offers recursion. `Policy::offers_recursion` in `crates/pipeline/src/lib.rs`
counts the forwarders and the `[[forward]]` entries today, and it counts the stub zones as well. So
the RA bit and the recursion gate hold for a server whose only route is a stub.

**Rebinding.** The rebinding check asks whether an alias from upstream leads into this network
(`04-blocking-and-first-deploy/11-first-deploy-safety.md`). A name whose recursive query goes to a
stub is read by the stub's setting. That holds where `Policy::local_answer` finds the stub as the
longest apex. It also holds where the name sits below a cut of a primary zone inside the stub
(`01-zone-lookup.md`). The stub holds no data for that name. So the check reads it the way it reads a
forwarded suffix: `rebind_protection = false` makes it inside
this network, and `true` makes it outside. Without that rule, `evil.com CNAME dc1.corp.example`
passes the check for a stub of an Active Directory domain. A client that follows the alias then gets
the private address of the domain controller.

As built, `tadoru_core::StubRule` holds the apex, the `rebind_protection` and the `dnssec` of each
stub, and `Settings::stub_rules` carries them to the pipeline. A stub with no rule takes the
defaults of a `[[forward]]`: protection on, and `validate`. A stub with its
protection off exempts the names under its apex from the check of rebinding, as a forward to a
router on this network does. `Policy::exempts` reads the route of each record's own name: the stub
or the forward of the longest apex. So a stub or a forward nested in an unprotected route keeps its
own names, and a private record of the nested route's name in the parent's answer is refused. An
alias from an unprotected stub into a zone of this server passes, and the zone answers it.

`Policy::local_answer` reads a name under a stub by the stub's `rebind_protection`, as it reads a
forwarded suffix, through one function over `Policy::elsewhere`, `Policy::route_leads`. That holds
for a name that no zone holds, and for a name below a cut of a primary zone. So an alias from
outside into an unprotected stub leads into this network, and the check of rebinding refuses it with
SERVFAIL. This covers a CNAME, the target of an SVCB or HTTPS record, and an alias to the owner of
an ANAME whose target is under the stub. A protected stub reads as the outside, and the check of
addresses reads the answer it gives.

**DNSSEC.** `dnssec = "validate"` checks the answers under the stub against the chain of trust. A
stub at or below a cut of a primary zone reads as Insecure instead. The unsigned zone above it
carries no chain (`01-zone-lookup.md`).
`dnssec = "insecure"` is the insecure route of a forward: a lasting setting of the route, for a private
zone whose parent proves that it does not exist (ADR-051).

As built, each stub with `dnssec = "validate"` judges its answers with a chain store of its own. A
link that one route proved says nothing about the zone of another route. The walk of the stub cannot
reach the parent of its apex. So the route judges each reply of the walk by the chain of trust, as it
judges the reply of a forward.

Each chain question takes the route of its own name (`Policy::chain_route`). The DNSKEY question at
the apex goes to the servers of the stub. The DS question at the apex goes to the route of the name
above, and the move up happens once. So the DS set of a zone one label below a stub comes from the
stub. The DS set of a stub inside another stub comes from the outer stub. A DS question of a client
at the apex of a stub takes the same route. A chain question whose route has nobody to ask, such as
a stub with no servers or no ordinary upstream, leaves the chain unbuilt, so the answer is SERVFAIL.
Below a cut of a zone of this server, the unsigned zone that holds the cut answers instead, so the
answer reads Insecure.

A stub that is `insecure`, or that sits inside an `insecure` forward or stub, judges nothing. The
same holds for a forward inside an `insecure` stub (`inside_insecure`). A stub at a cut of a primary
zone keeps its chain store. Its DS question reaches the zone of this server, so its answers read
Insecure, with AD clear.

An alias out of a stub is judged as aliases alone (`resolver::Chase::aliases`). The name at its end
belongs to another route, which answers or denies it. The answer of the whole chain takes the
weakest state of its parts. So it carries AD only where every route proved its part. Aliases from a
zone of this server leave the chain no stronger than `unchecked`.

A reload keeps the chain store of a stub, or of a validating forward, on three conditions. The route
starts at the same servers or destinations, and the rule of SHA-1 stays. The DS question at its apex
or suffix also goes to the same chain store as before (`renew_chains`, outer first, stubs and
forwards in one pass). A name at or below a cut of a zone of this server takes the route of the
child of the cut there, as the query path sends it (`Policy::chain_route`). Where that route has
nobody to ask, the zone that holds the cut answers, so the route below reads Insecure. Review found
such a name read as the zone, so a refresh of a stub at the cut left the routes below it as they
were, and then found the route with nobody to ask answering SERVFAIL. A publish through
`reload_zones` keeps the stores, except where an update adds or removes a cut above a validating
route.

A flush and the probe of a negative trust anchor reach the store of each stub
(`Policy::chain_stores`). The probe under a stub asks each server of the zone for the SOA set, as the
probe of the walk from the root does. The route judges each reply (`StubWalk::probe`). Under an
`insecure` stub, the probe uses a walk that sets DO and CD. It also uses a chain store for that probe
alone. So no link of the private zone reaches a store that a route reads.

A reply of the probe under a stub that holds an alias makes the probe Failed, so the negative trust
anchor stays until it ends. The probe follows no alias: nothing is asked of the target, and no link
of it is dropped.

This stays. The task of a probe that follows an alias out of the stub was deleted: the maintainer
decided on 2026-10-21 that an alias reply keeps the probe failed, so the anchor ends at its `until`
or by hand. Following the chain was judged not worth its cost. A first try was found unsafe. The plan
of a second try had to follow the whole chain across routes, with one bound and one test of a loop.

### Conditional forwarders (ADR-072)

`[[forward]]` stays the one way to send a suffix to a resolver. Its destinations now take the forms
of `forwarders`: a plain address, `tls://`, `https://` and `quic://`, with the certificate check of
`08-encrypted-transports/04-encrypted-forwarders.md`. `tadoru_core::Forward` holds a list of
`Forwarder` values rather than socket addresses. The self-loop check, the rebinding setting and the
DNSSEC setting of a forward apply to every form.

As built, `Forward::new` takes the first `Forwarder` and the rest, so a forward is never empty, and
`Forward::to` gives them in the order of the file. `config` reads each destination with the reader
of `forwarders`. A `to` that mixes plain and encrypted destinations is refused, for the downgrade
reason of `forwarders`. A forward holds 8 addresses in all, counting each address of an encrypted
destination, because each address is an upstream of its own. `resolver::Upstream::routed` turns
one `Forwarder` into its upstreams for `forwarders` and for each forward alike. The self-loop check
meets each destination against `listen` and the listener of its own transport. The trust store
refusal names `forward[i].to[j]`. `AnswerIdentity` holds each destination as the file writes it,
so a forward that moves to an encrypted form keeps no answer that came in plain text.

Review found three gaps in the reader of `forwarders`, which `to` now shares, and closed them for
both. The address list is the last parenthesis, because a DoH path can hold one. `PeerName` refuses
a last label of digits alone, such as `resolver.123`, because rustls refuses it and the entry would
have no upstream. `::ffff:0.0.0.0` is refused as a wildcard, as `0.0.0.0` is. The DS question for
the suffix itself goes to the route of the name above the suffix, because DS is data of the parent
zone (`Policy::chain_route`): a zone of this server, where nothing is asked and the names read
Insecure, a stub or a forward above, or the ordinary route. On the ordinary route, recursion or a
plain `forwarders` list sends the name of the suffix in plain text. For a forward that validates, a
change of that route moves the trust epoch of the forward (`renew_chains`, ADR-153). The manual says both next
to the encrypted forms of `to`.

An override of one name inside a forwarded suffix is a primary zone for that name. It beats the
forward, as an operator's zone always does.

### Turning a zone off

`enabled = false` keeps the zone in the configuration and out of the set that answers. The reader
still checks the zone, so a zone turned on again is a zone that reads. A name of a zone that is off
goes to the next class of the route: a forward, a built-in zone or the upstream.

As built, the zone stays in the set with a flag (`Zone::enabled`), and keeps its journal and its
marks, so a zone turned on again finds them as they were. The index of the set leaves it out, so the
lookups pass over it. A zone of an operator above it then covers its names, as the longest apex of
its class. It serves the records that the zone turned off hid. Those records meet the rules of the
set again, so turning a zone off can refuse a set that passed. The rules across the zones of a set
and the checks against `server.toml` read a zone turned off as no zone, and run on it when it is
turned on again. Its own rules run when it is read. Its records count toward the budget of the set
and its ANAME owners toward their limit, so turning it on changes neither. An update of it is
REFUSED, as an update of a name outside every zone. The refusal comes before anything writes for
it, so it makes no remake of its journal and no row. `tadoru health` names it with the state `off`.

### Turning a record off (ADR-069)

A record turned off is a line `;off <record>` in the master file. The reader reads the record after
the mark and keeps it in a list beside the zone. It does not exist for the lookup: it makes no empty
non-terminal, it satisfies no rule, and it is no cut, no wildcard and no alias. The reader still
checks its syntax, so a record turned on again reads.

Turning a record off or on through the API is a transaction of the journal
(`05-dynamic-updates.md`). Turning it off is a removed record with the flag "turned off". Replay
moves the record from the served set to the list of records turned off. The checkpoint writes the
`;off` line in place of the record. Turning it on is an added record with the flag "turned on".
Replay moves the record back from that list, and the checkpoint writes the record in place of its
`;off` line through `Document::apply`. An added record without the flag never touches an `;off`
line. An update that adds a record that is off changes nothing: the operator turned it off on
purpose, and only "turned on" brings it back. The record change of the API refuses such an add as
`turned-off`, and names the line (ADR-095). The reader refuses a file that holds one record both as
served and as off. Two more flags cover the list itself: "added as off" puts a record straight into
the list, and "deleted while off" removes it from the list. A deletion of a record that is off goes
through the API with the second, and a rollback uses both.

As built: the mark stands at the start of the line or after blanks, and the record after it names
its owner. Its owner and its lifetime do not pass to the lines below, and the line after it names
its owner, through directives, comments and an `$INCLUDE`. A directive, an ANAME or a SOA after the
mark is refused. A record turned off must be inside the zone and written once. A record is the same
record by the identity a set uses: its owner in any case, its type and its canonical data (RFC 4034
section 6.2), not its lifetime. A journal replay skips an add of a record that is off, as an update
does. Records turned off count toward the record limit of a zone and the budget of a set.

The replay reads the flags as built (`Zone::replay`). A record turned off leaves its set as
written and joins the end of the records turned off. One turned on or deleted while off is taken
from that list by the identity above, whatever its lifetime, or the replay refuses it. One turned
on joins its set as the transaction writes it. One added off joins the list, and the zone refuses
one that it serves or holds off already. No SOA is turned off. An add without a flag is read
against the list as the removals of its transaction leave it. `Change` carries the records that
leave and join the list (`off_removed`, `off_added`), and `journal::Transaction::change` writes
the flags from it. The checkpoint adds or removes the mark in the line of the record and keeps
the rest of the line (`04-zone-files.md`, rule 9). The frame of the journal is the one of its
first form, so every journal reads as before. A build older than this one stops a zone whose
journal turns a record off or on, until a checkpoint holds that history in the file.

### The routes

| Route                                  | Does                                                         | Role     |
| -------------------------------------- | ------------------------------------------------------------ | -------- |
| `GET /api/zones`                       | Each zone and stub: id, name, kind, enabled, state, serial   | Viewer   |
| `POST /api/zones`                      | Create a zone: one `Batch` of `zone.toml` and `records.zone` | Operator |
| `GET /api/zones/{id}`                  | One zone: its row, with its stub state and ANAME states      | Viewer   |
| `PATCH /api/zones/{id}`                | Change `zone.toml`                                           | Operator |
| `DELETE /api/zones/{id}`               | Delete the zone                                              | Operator |
| `GET /api/zones/{id}/records`          | The records at the head, in text form, in pages              | Viewer   |
| `POST /api/zones/{id}/records`         | One change: records to add, remove, turn off and turn on     | Operator |
| `GET /api/zones/{id}/export`           | The zone as a master file (`04-zone-files.md`)               | Viewer   |
| `PUT /api/zones/{id}/import`           | A master file as a new zone, or as its records (ADR-150)     | Operator |
| `POST /api/zones/{id}/freeze` and `thaw` | `06-freeze-thaw.md`                                         | Operator |

The list, one zone, the records and the export read the view of the zones (`config::command::view`).
The view is the live snapshot and the state of each zone in one pointer, published together, which
no reader locks. A reader gets the view before a writer or the view after it, each whole. The query
path switches inside the writer, before the view is published. So for that moment a GET can show
the zones before, while the query path already serves the zones after. A writer that panics under
the lock leaves a view whose states do not read. The routes then answer `503` until the next writer
builds the view again.

As built, the list and one zone hold the stub zones of the view too, with the kind `stub` and the
state `static`, because a stub takes no update and no change of records. A stub has no `serial`
and no counts, so `serial` is optional now. `/records`, `/export`, the freeze and the thaw of a stub
answer one 404 that names it as a stub zone, so a client that sees it in the list does not read it
as gone. `DELETE` deletes a stub, as the paragraph of `POST /api/zones` below says. `PATCH` changes
the settings of a stub's `zone.toml`, and the check of the revision refuses a key of a primary there
(`12-zone-replication/02-axfr.md`, review ZRP-P-001, decision 130).

`GET /api/zones/{id}` of a stub adds `stub`: where its servers come from, the primaries of
`zone.toml`, and for a learned stub the state of its last refresh (`fresh`, `due`, `expired`, or
`unlearned` before the first), its time, its timers, its servers and the primaries they were
learned from. The state is read from the clock at each request with `zone::LearnedStub::state`, so
it moves from fresh to due with no publish. The route reads the stub routes that the query path has
in force, not the map of what the stubs learned: each policy that the pipeline puts in force
publishes its `zone::StubsInForce`, with its revision (`DnsService::stubs_in_force`). A stub,
static or learned, shows its servers only where its route of the revision of the view is in force
at its apex. Otherwise it is `pending`, with no server. A stub that is off has no route, so it has
no state and no server. The API holds the report through `api::Published`, which gives `load`
alone, so no route writes what the query path reads. Review found the API reading the writable
map, ahead of the routes. The policy and the report are two stores, the policy first. So for the
moment of one store after a refresh of a learned stub within one revision, the route shows the
servers before. That changes no answer of DNS, and the maintainer accepted the window for an admin
view (review ZS2-001).

`GET /api/zones/{id}` of a zone with ANAME records adds `anames`: each owner in canonical order,
with the state of its set (`fresh`, `stale` or `missing`), the time a lookup last wrote it, and the
time of the sample (`03-aname.md`). The flattening task publishes `tadoru_core::AnameReport`, with
the revision it follows, at each revision that it follows and at each sample of `dns_aname_sets`,
every ten seconds. The gauge and the report come from one sample, so a state is at most ten seconds
old. A report of another revision than the view gives every owner the state `pending`, because an
owner whose targets changed keeps its name. An owner that the report does not hold reads `missing`.
The list leaves `stub` and `anames` out, so it stays small. The states move with no new revision,
so the answer carries `Cache-Control: no-store`, and its entity tag stays the tag of the revision
and its record, which `If-Match` of a change takes (ADR-099). The list `GET /api/zones` carries no
entity tag, because its states move with no new revision.

`GET /api/zones/{id}/records` gives the records in pages, with the version of the inputs of the
zone (ADR-095 Decision 7, `ZoneView::records_version`). The version is opaque to a client. It names
what the records of the zone are made from, and nothing else:
- the zone id
- each file of the zone's directory in the running revision, with the digest of the manifest
- the head: the zone at its files, or the journal, the base, the place of the head and the digest
  of the journal up to it. The base is the base of the marks of the revision where they name the
  journal. Where they do not, it is the base in the header of the journal, which the writer keeps
  in the head, so a view reads no file. The first journal that an update makes under a revision is
  such a case, and the next revision marks it at that base. So that revision moves no version.
- the zone is at its files wherever the snapshot serves them, though the process keeps a head of
  the journal: the revision lists the zone with no anchor, the head is of an older revision, or
  the marks of the revision are at the head, as after a checkpoint or a thaw. A start then finds
  no transaction to replay, so the version after it is the same. A reason at the files that a
  writer notes, such as a missing journal, moves no snapshot, so the zone keeps the version of
  its head. A zone that the start serves at its files has no head of the journal.

A view that lacks an input of a zone gives it no version, and the routes answer `503`. A zone that
the snapshot holds stopped for its journal has no version either, whatever its state says. A zone
that `zone.toml` turns off and the start stops for its journal is named `off` in its state, with the
reason of the switch, because a zone turned off answers no name. The snapshot holds an empty zone
in its place. The list of the zones gives it no count of records, and its records and its export
answer `503` for the stop, as for any zone stopped for its journal.

So two equal versions of one zone name the same records, across a restart, a rollback and a
restore. A version moves with a change of its zone alone: an update, a checkpoint of that zone, and
a revision that changes a file of its directory. A revision that changes another file, and an update
or a checkpoint of another zone, move no version. An edit of the directory that changes no record,
such as a comment, moves it too. A page after the first names the version of the page before, and a
version that moved is a `409`. The entity tag carries the same value, and the record change of
ADR-095 takes it as its `If-Match`.

What a zone directory holds depends on the kind. A primary and a static stub hold `zone.toml` and
`records.zone`. A learned stub holds `zone.toml` alone. `config` reads the pair by kind, and refuses
a learned stub with a `records.zone` and a primary or a static stub without one.

A record change through the API is the desired-state edit of ADR-095, and not an RFC 2136 update.
RFC 2136 lets an update ignore a record and still answer NOERROR, and an add there retimes its set.
An operator in the portal expects each line to do what it says. So each line acts where the zone is
not yet as it says, and is in effect where it is. An update ignores some records, such as a CNAME
beside data. Through this route each of them is a `422` that names the line and the rule, and
nothing changes. ADR-095 holds
the whole of the route: the lines, the lifetimes, the key, the stored answer, the recovery, the
quotas and the bound of its audit. ADR-158 extends `replaces-itself` to any two lines among the adds
and the turns on, so a turn on never reads `applied` for a record that a later line of the same
request replaced.

As built, `zone::Edit` is the request of the record route checked alone. It holds each record line
beside its text as sent (`zone::Sent`), so a refusal under the lock quotes the line it names, and
no list of texts can part from the list of records. The text of a `set_ttl` item is a rendering,
`<owner> <TYPE> <ttl>` such as `www.example.com. A 600`, made from the parsed item rather than cut
from the JSON. The main agent chose this on 2026-10-21, where ADR-095 is silent, because the item is
the one source and the rendering is the same for every spelling of it. The octets of Decision 4
hold RDLENGTH. Beside the checks of ADR-095, the request alone refuses a line of a type that no zone holds, a
record with no wire form and a text with a NUL, each a `400` with no rule token. The checks run
in a fixed order, and among the lines that break one, the line of the lowest rank answers: its
list, then its octets, and of two lines with equal octets the later one sent. Of two lines that break a rule together, the line met second in rank order answers. So two
orders of one request name the same line, by its list and its octets.

As built (task 10a), `zone::read_line` reads one line of the route, and `zone::read_owner` the
owner of a `set_ttl` item. A line is one entry of the tokenizer of a master file, on text with no
line end. It holds no comment and no parenthesis outside a word, no directive, and no blank before
its owner. A byte that a backslash escapes stays in its word, so each line of `Zone::master_line`
reads back. The reader has no origin. It reads the owner and the data against two origins of one
length in the name `invalid` (RFC 6761), and refuses the line where the two reads differ, because a
relative name or `@` takes the origin wherever it stands. That holds for the one name of the data
of NSEC and RRSIG too, which `dns-proto` reads in no text form: its word is read as a name under
each origin, so only an absolute line of a signer type is `signer-type` (review of task 10,
R10A-2). The check of a `;`, `(` or `)` outside every word is one pass over the line with a cursor
over the words, which the cut gives in order; a scan of every word for each such octet was
quadratic, and one long line held a worker of the runtime for seconds (R10A-1). A backslash at the
end of a line escapes nothing, and the cut drops it, so the line is refused (R10AA-003). A
lifetime is optional, and so is the class `IN`; no `$TTL` gives a lifetime. An ANAME line is
`Line::Aname`, and a type that a signer makes, in either form, is `Line::Signed`, so the route
refuses each with its rule and its line. The reader of a zone file refuses those types with a
message of its own, and ADR-095 makes `signer-type` a `422`. After the review of task 10, task 10a1
was over the size of one commit, so the tests of the refusals, of the names of a signer type, of a
dangling backslash and of the count of the steps of the check are task 10a1b. The line of
`Zone::master_line` of each record of a zone of every held type reads back to its record (task
10a2), and the fuzz target `edit_line` holds the reader to the master line of each record that it
reads, on any text.

As built (tasks 10e1 and 10e2), the route reads a request alone in `api::zone_records::request`,
in this order: one `Idempotency-Key` of 1 to 255 octets of visible ASCII, taken as sent as the
other routes take it; `If-Match`; a body of the type `application/json` (`415` otherwise); the
JSON, with `deny_unknown_fields`, where `null` for a list is a `400`; the count of the lines and
items; each line and item in the order of the lists; then `aname` and `signer-type`; then the
rules of `zone::Edit::new`. Each list keeps one item past 1,000 as it reads and passes over the
rest with no copy, so a body of many short items holds no more than that, and is a `413`
`too-many-lines`. A line or an item of another form is a `400` `unreadable-body` with its list,
its index and its text cut at 200 octets. An ANAME line, an ANAME `set_ttl` item and a line of a
type that a signer makes are a `422` with their rule, named in the order of the lists and not by
rank, because an ANAME has no octets of a record to rank by; the first in the order of the lists
answers, and only after every line reads. A refusal that no row keeps has the members of a stored
problem (`RecordProblem`). The main agent chose the tokens `bad-request`, `unreadable-body`,
`wrong-content-type` and `too-many-lines` on 2026-10-24 (plan of task 10, Q14), for the
maintainer to confirm.

As built (task 10f), `api::zone_records::answer` sends each answer of config. A stored answer goes
out as its row keeps it: its status, its `ETag`, and its octets, as `application/json` for a change
and `application/problem+json` for a problem. Every other answer is a `RecordProblem` of the rule
that config names, with the rule as its `rule` member; a `503` with no rule is `unavailable`, the
type that `GET /api/zones/{id}/records` gives for records that are not known. `Retry-After` is the
time that config gives, at least 1 second, so a time of 0 never makes a client send again at once;
a `429` with no time waits a day, and `audit-full` with no time one tick of 60 seconds. No other
answer carries one. A `500` that no row keeps, and `ids-taken`, log an error with the rule and the
zone, and never the key, the body or `If-Match`.

As built (task 10g), the handler `api::zone_records::change` proves the caller again with
`writer_or_socket`, as every zone write route does, reads the request alone, and then makes the
repeat lookup of `record_repeat` before it takes a place among the writers, so a settled repeat
takes no place (review of the plan of task 10, T10P-002). It reads the request on a blocking thread,
eight at most at once, past which a request is `503` `too-many-changes`, so a long line never holds
a worker of the runtime (review of task 10, R10A-1). The detail of that answer names the readings,
not the write path, and `read_on_a_place` takes the bound as an argument, so a test holds a bound of
its own (R10C-001, R10C-002). Where the reading and the lookup take the whole deadline, the change
takes no place among the writers and starts nothing, and the answer is `503` `out-of-time`, which is
safe to send again (R10B-1). The lookup runs on a blocking thread, eight at most at once, within the
write timeout. Where its bound is full or it does not finish, the request goes on, because
`submit_record_change` looks again before the lock. Where every place among the writers is taken,
the handler looks once more, as Decision 5 says, and anything but a settled row is `503`
`too-many-changes`. The change then runs on a blocking thread within the write timeout of 20
seconds. A flag says that it is still wanted, which the handler clears when it ends: at its
deadline, which answers `503` `still-writing` and names the key, and where the client closes the
connection and the server drops the handler. The change is wanted only before its deadline as well
(`still_wanted`). A change that has not passed the second check of whether it is wanted then writes
nothing, and a retry with the key lands or gets what the first one did. Since task 10i1 the route is
in the router, with its row in the table of the guard: the role `operator`, the kernel's word on the
socket, and a body of 1 MiB at most. So the guard proves the caller and its role before any byte of
the body, and answers a body past 1 MiB with `413` `body-too-large` before the handler. After the
review of task 10, task 10i was over the size of one commit, so the fixes of the reference of the
route are task 10i2, and the code and its tests name task 10i where they mean 10i1. Since task 10i2
the reference names the problem of the route for each of its answers, and the guard adds its shared
problem only where a handler declares no problem document. The deviations from RFC 9110 and from the
draft of the IETF for `Idempotency-Key`: a stale `If-Match` is `409` and not `412` (ADR-099 point
7); the key is the field value as sent, not a Structured Field string, as the other routes take it;
and a request again while the first runs waits for it, or answers `503` `unsettled`, where the draft
answers `409`.

The working sets of an update give a record change four things more: the record that a set holds
as the zone wrote it, whether an add would replace a record of its set, the lifetime of a whole
set, and a serial that moves for a change of the records turned off alone, where the caller says so.
An update passes no such change, so it moves its serial as before. The list of the replay gives the
record that a take finds, as its `;off` line wrote it.

The engine (`Zone::apply_steps`) places the lines that act in the six steps of ADR-095, each step
in the order of the octets of Decision 4, and runs them on the working sets of an update. A turn off
moves the record as the zone wrote it, in its case and with its lifetime, to the list of records
turned off, and the journal writes the records turned off in the order of the steps, so the list
that a start reads is the list that the engine made. A turn on takes the record of the list as its
`;off` line wrote it, and serves it at the lifetime that the planner gives. A change of the list
alone moves the serial too. The zone after is built from the change by the replay of the journal,
after the checks of one transaction that a start runs, so it is the zone that a start serves. The
guards of the working sets, a replacement, the last NS record of the apex and a turn on of a record
that is not off, are each the stored `500` `unreplayable`, because the planner keeps them out, and
so is a change that holds something and leaves the serial. A zone that `$INCLUDE` splits is
`kind`, before a stop, and a zone of this build and a stopped zone are guards that config answers
first.

`Zone::edit` plans the request against the zone before it and then runs the engine. A zone serves
a record where it holds it, glue and the records of a cut included, and the record is not turned
off. The planner judges each line by the table of ADR-095, refuses `outside-zone`, `turned-off`,
`absent`, `two-lifetimes`, `lifetime-differs`, `last-apex-ns` and `apex-ns-expiry`, the last two
on the NS set of the apex that the request leaves: empty, or with no record without an expiry
time (ADR-334 point 5, `11-console-parity/01-zone-editing.md`). It gives the outcome of each line in the order of the fingerprint. A
request whose every line is in effect is `unchanged`, with no engine and the serial before. Two
readings where ADR-095 is silent, which the main agent chose on 2026-10-21: a `set_ttl` item of a
set that the zone did not serve acts, because the set had no lifetime, so the same request again
reads it in effect; and `Zone::edit` takes the lifetime of rule 4 as a parameter, from `zone.toml`
or `[zones]`, because `zone` reads no configuration.

The planner refuses `replaces-record` too: an add or a turn on of a CNAME, a DNAME or a WKS record
whose set still holds a served record of other data, of the same address and protocol for WKS, that
the request does not remove or turn off. The cap of the change runs after the zone after is built,
in the order of Decision 5: at most 10,000 records in its four lists, a record turned off or on
counted in two of them and the SOA pair included, and at most 1 MiB in its frame of the journal,
else `change-too-large`. Its text, which `zone` writes, names the cap that the change passed and the
two ways on: more requests, or, for a `set_ttl` of a set of more than about 5,000 records, a freeze,
an edit of the file and a thaw. Each refusal of the zone gives its rule token and its line where one line
caused it (`EditRefusal::rule`, `EditRefusal::line`). The tokens that ADR-095 does not name are
`cname-beside-data`, `data-at-cname` and, for the stored `500`, `unreplayable`, which the
maintainer accepted on 2026-10-21, and `apex-ns-expiry` of ADR-334 point 5. A zone that the change leaves breaking one of its rules, data
below a DNAME, a DNAME at a cut or at a wildcard, a loop of DNAMEs, or an MX that names an alias,
is `broken`, with no line. An alias into another zone of the set is the `cross-file` check of
`config`.

A property test draws a zone with records turned off, among them aliases, and a request of lines
that act, are in effect or are refused, and runs it in four orders: one result in each, by the rule
and the text of the line a refusal names, or by the change, the zone after and the outcome of each
line. Each result holds one outcome per line in the order of the lists, and a refusal is one of the
closed set of rule tokens. A change moves the serial once by the scheme, at serials beyond 1 too,
and replays to the zone after whole, its ANAMEs included. The same request again is unchanged, with
every line in effect and the serial of the zone after. The fuzz target `zone_edit` holds
`Zone::edit` to the same rules on any zone and request that read, and the fuzz jobs of CI run it.

As built, the stored result is the table `record_changes` of `control.sqlite`, and its `CHECK`s and
triggers hold the rules of ADR-095 Decision 6 in the database:
- The precondition is the field lines of `If-Match` joined with `, `. The route bounds that joined
  value at 1,024 octets, separators included (ADR-160), so a request that passes the route fits the
  row. The value is the visible ASCII of the tags, with a space or a tab between them, and a
  visible octet first and last. The main agent chose this reading of "visible ASCII" in Decision 6
  on 2026-10-21, because a list of tags as sent holds the spaces between them. The joined lines
  lose their blanks at both ends, and an `If-Match` that is an empty list, such as an empty field
  line, is kept as `,` (task 10b), which the bounds of the row take.
- The row keeps no `ETag`. The tag of an answer is the version as a strong tag, so the row cannot
  hold a tag that names another version.
- No stored answer is a `429` or a `503`, and no text holds a NUL.
- The command of a row is of origin `api`, with no revision, no generation and one zone, from its
  insert on.
- A pending row stays until it settles. `applied` needs the place of its command in
  `journal_places` first, with the highest sequence of its journal at or past it, and `failed` and
  `unknown` need none there. A row takes no place but its own, and the place of `applied` stays.
- A settled row is frozen. A settlement that comes again reads the row and compares, and a restore
  closes the window of a row by a delete or by a mark outside the row.
- The settlement reads the row with every rule of the read but the window, so it reaches a row past
  its window. It names the command as well as the key. A key names a later command once the row of
  an earlier one left its window, so a key with no row of the command is `Gone`, before the builder
  of the settlement runs, and a late settlement never settles the row of another command.
- A second settlement compares the canonical one: the result, its witnesses, the answer, and the
  state and the problem of the command. The problem is prefixed and cut to 4,096 octets, as the
  ledger keeps it. The time is not compared, because a settled row is frozen. The same is
  `Already`, and another is `Otherwise`, which carries the row, so the caller logs both.
- `applied` reads the holder of its place first. Another command there is `PlaceHeld`, with nothing
  written. The place of the command itself stays, and the highest sequence of the journal still
  rises to the place, and never goes down. `failed` and `unknown` take no place, so another command
  at the place does not stop them.
- The state of the command follows the result in one direction alone, because SQLite checks no rule
  at a commit. So `settle_record_change` writes the result and the state in one transaction, and the
  start finds a settled row whose command stayed at `received` and moves the command on.
- A pending row keeps no answer, where Decision 5 step 14 has it hold the answer of a change that
  lands. The row keeps the outcome of each line as one octet, the index of its list (`add` 0,
  `remove` 1, `turn_off` 2, `turn_on` 3, `set_ttl` 4) times two, plus one where the line acted.
  So the settlement, and the recovery at a start, build the answer list by list from the row.
- A settled row answers while the wall clock is before its settlement plus 24 hours, as Decision
  10 has it, and a settlement past the clock answers too, as after the clock steps back. That
  fails safe: it brings back the first answer of the same key, and applies no change twice. A row
  that the prune deleted answers no more, whatever the clock does after (ADR-161). A
  settlement so late that its time plus 24 hours passes the largest time that the ledger holds
  answers at every time, because its window has no end that the ledger can hold. The read, the
  insert, the quotas and the prune take this one rule of the window (`answers_at`).
- The read of a row holds each column to its bound before it reads it, and to the exact columns
  of its result. It holds the row to its command, of origin `api` with no revision and no
  generation, to its one zone, to the witnesses of `applied`, and to no place of `failed` or
  `unknown`. A row past its window reads as none before any of that, so a row past it that does
  not read is new to the insert. The probes and the read share one snapshot.
- The read holds the state and the problem of the command to the result, as the trigger of
  migration 10 has them. `applied`, `failed` and `unknown` can also have their command at
  `received` with no problem, which the repair moves on. A result that writes no journal settles
  its command with its row, so it is never at `received`. Every other pairing, and a problem that
  is not text of 4,096 octets at most, is unreadable.
- The owed list, for the recovery of a start, reads every row. It holds each key id to its 16
  octets first. It gives each row that is owed a result, pending or settled with a journal and its
  command at `received`, and each row that does not read, as its error. So a damaged row hides no
  other, and none is taken as done.
- The repair names the command, and moves it from `received` alone, with a fixed problem: "the
  ledger settled the change, and the start moved its command", after "the outcome is not known: "
  for `unknown`. It says what the repair knows, and no more.
- A start keeps a row past its window that waits for the repair, and is `RecoveryOwed`, because
  the repair finds that row by its key.
- Migration 11 gives each row its era, and `record_change_era` holds the current era in one row.
  A start copies the current era into its row, and the era of a row never changes. Triggers hold
  the era of a row, and hold the current era to one row that moves up alone: an update, a delete,
  an insert and a replace of it are refused. A row of an earlier era never answers. A start of its
  key replaces a settled row of an earlier era. A pending row of an earlier era stays, and a start
  of its key is `RecoveryOwed`, because the recovery of the next start settles it. So the era, and
  not a time, decides what a restore closes. `advance_record_change_era` moves the era up by one,
  in one transaction. `tadoru restore` calls it right after the files of the archive are in place,
  before any other database of the installation opens and before its mark clears. Where the
  archive carries a `control.sqlite`, by the entry of its manifest, the restore checks the staged
  copy of the ledger with the same rule, after its migrations and before anything is replaced,
  and the installed file is that copy. A failure after the replace leaves the mark, and a run of
  the same archive puts that copy back and moves its era once. The archive's era decides the
  result, not the era that ran before the restore. Where the archive carries none, the restore
  replaces no ledger and deletes none, so the ledger of the state root stays with its rows. The
  restore then checks that ledger by the same rule before its mark, and moves its era after the
  files are in place, so its stored answers close too. Review found them left open (E4-001).
  Each run over such an archive moves the era of that ledger once, so a run again after a stop
  moves it once more, which closes nothing less. That ledger, its `-wal` and its `-shm` must each
  be a regular file of one name: a link, a file of another kind or a second name is refused
  before the mark, for every archive (F4-003, `06-freeze-thaw.md`). The restore prints no line about the era. A restore that stops
  after its mark, among its files or after them, leaves the mark, which refuses the server start
  and a backup. The store reads no mark, so the archive's rows answer through it until the same
  archive runs again. A rerun replaces the file again, and moves the era once from the archive's,
  so the era comes out the same at every step it stopped at. Recovery runs only at the server
  start after the mark clears.
- A move up closes every row only where each holds an era that the ledger has had. So one rule,
  `check_record_change_era`, holds the ledger to that: exactly one row of the era, with an integer
  era from 1 and below the largest integer, and every row of `record_changes` of an integer era
  from 1 through it. The check then runs the move itself, in a transaction that it rolls back, and
  holds it to what it has to do: one row changed in the whole statement, its triggers included,
  one row of the era left, at the new era, and every row of `record_changes` below it. So a
  trigger of the ledger that aborts the move, ignores it, moves the rows with it, or writes beside
  it in any table is refused too. A restore runs the check on the staged copy of the
  archive, and the move holds itself to the same rule in its transaction before it commits. A
  ledger that breaks it is refused, with nothing written: an era at its maximum cannot close its
  stored answers, a row of an era past the current one would become current, and a move that
  does not take would leave them open.
- The read and the start hold the era of a row to an integer of the eras that the ledger has
  had, 1 to the current one, and the flag of the shared quotas to an integer 0 or 1. A row that
  breaks either is unreadable while it would answer, so a damaged row in its window is never
  taken for a row of an earlier era and replaced.
- The quotas count settled rows of the current era in the window, inside the transaction of the
  start, after its builder runs. A journal row is `applied`, `failed` or `unknown`, and a quiet row
  `unchanged`, `not_held` or `refused`. A pending row counts against nothing. A journal start
  counts against the journal quota of its caller, and against those of its zone and of the server
  where it counts against the shared quotas. A quiet start counts against the quiet quota of its
  caller alone. A row of a caller of the socket or of an account with the role `admin` does not
  count against the shared quotas. The start sets that in its row from config, and it never
  changes. The rows of migration 10 count. A flag that is not the integer 0 counts, so a damaged
  flag, a real 0.0 or a NULL included, counts against more quotas, not fewer. Each limit is at
  least 1.
- A start past a quota is `OverQuota`, with nothing written, the delete of an expired row of its
  key rolled back too. It names the quota whose release is latest, and the seconds until the
  oldest counted row of that quota leaves the window, as Decision 10 has it, or none where that
  window has no end that the ledger can hold. Where a limit was lowered past the count, a retry
  at that time can be past the quota again, and gets a new time. The count takes a row where
  `answers_at` does, so the window in SQL is the window of the read.
- Decision 5 holds the quotas and the bounds of the audit before `made_journal`, but the start
  needs the place of a journal change, so config makes the journal before the start. So
  `admit_record_change` gives what the start would meet, with nothing written, and config runs it
  before `made_journal` (task 6b). A change that a bound refuses, or a repeat of a key whose row
  answers, then makes no journal. The start stays the authority, because a writer outside the
  lock of the applier can go in between.
- The prune of the window deletes, in one transaction and in batches of 1,000 rows at most, the
  settled rows that no longer answer. It takes the rows of an earlier era first, by era, time and
  key, and then the rows of the current era past the window by `answers_at`, by time and key. An
  era that is no integer of 1 or more is none that the ledger has had, so its row stays. An
  `unchanged` row takes its command and its zone with it. Every other command stays as audit, with
  its zone and its places, and the highest sequence of a journal stays. A pending row of any era
  stays. A row of `applied`, `failed` or `unknown` whose command stayed at `received` stays too,
  because the repair of the next start finds it by its key, as the start keeps it.
- Each walk of the prune seeks its rows in the index of the window, (era, time, key), so a batch
  reads no row of the current era in the window, and sorts nothing. The two walks share one
  budget of rows to delete, and each reads 1,000 rows at most, the rows it keeps included. So more
  than 1,000 kept rows ahead of a row that can go hold that row back. The kept rows wait for the
  recovery of the next start, which settles or repairs them. The era of a row in either walk is
  held to an integer. The prune returns its count, so a caller calls it again while a batch is
  full. The rounds of the prunes call it (task 9a2).
- The rounds of the prunes of a tick (`ConfigManager::prune_rounds`, tasks 9a1a to 9a3) share one
  budget of 10 batches and 50 ms among every prune: the window, the audit, and the ledger of
  ADR-157 once L2 builds its arm. ADR-163 replaces ADR-157 point 6 with it. A round runs one batch
  of each arm in, in the order window, audit, ledger, turned by the count of the ticks, so each
  arm leads in its turn. Before each batch the rounds read the queue of updates, and stop where an
  update waits, and they take the batch from the budget. An arm is out after a batch that says
  no more rows wait, or a failed batch, and the audit after its one batch. A batch of the window
  says more where it took a whole batch (L2d4a of `10-dynamic-updates-later.md`), and one of the
  ledger where it spent its allowance of 1,000 rows or its 100 deletes, though it may stamp and
  delete nothing (L2d4b). Each batch holds the lock of the applier for itself, and reads the
  clock right after it takes the lock, as a request reads its own after its barrier (ADR-161).
  The ledger reads the wall clock once a process, for its frame (ADR-166 point 2), and the store
  reads the instant after the writer lock. The audit builds the bases of the running revision (`journal_bases`) in the same hold
  as its delete, and deletes nothing where they do not read. A batch keeps its count before the
  lock goes, so a panic after its commit keeps the count. A panic before it becomes the event of
  its batch. Either ends the rounds. The rounds give their events in order, and why they ended, and the binary
  counts them (task 9b). The start runs one batch of each arm after the recovery and the replay.
- The audit of record changes is the commands whose id starts with `records:`. Migration 12 keeps
  that prefix for them: an insert of such a command of another origin than `api`, with a revision
  or a generation, or over a command that is there, is refused, and so is a change of its id or
  its origin. The other writers of commands refuse the prefix before that. Triggers keep the count
  of the audit exact in `record_audit`, so a start reads it in one row. A ledger that holds a
  command with the prefix that is no command of a record change stops migration 12, which names
  up to 20 of them, and the server does not start until an operator moves them.
- The prune of the audit deletes a command of origin `api`, past `received`, with no row in
  `record_changes` and no pinned place, where it came more than `audit_seconds` ago, or the audit
  holds more than `audit_rows`: the oldest first, then by id, in batches of 1,000 at most. The walk
  reads 1,000 commands and places at most together, those that stay included, so commands that
  stay ahead of one that can go hold it back until a checkpoint folds their places or the prune of
  the window takes their rows. A command whose places run past the reads counts as pinned. The
  walk stops at the first command that is neither old enough nor past the bound. A command goes
  alone, and the cascades take its zone and its places. The highest sequence of each journal
  stays.
- A place is pinned where the running revision reads it, as Decision 10 has it. Config gives the
  `JournalBases` under the lock of the applier, and holds them to the commit: for each journal
  that the running revision reads, its zone, the base of the zone, and for a journal that a cut
  replaced its cut point. A cut keeps the sequences, so such a journal is read from the base of
  the chain through its cut point, and the next from there on. A journal that no revision that
  runs reads, one that a remake replaced, one of a deleted zone, or one of an archive after a
  restore, is not named, and its places pin nothing. A zone that the running revision lists with
  no anchor, as a rollback or a restore leaves it, is the exception: every journal of its own that
  the ledger or the header of its file names pins from 0 (ADR-162). A place that does not read
  pins its command.
- The start holds the bounds of the audit after the quotas, as Decision 5 orders them, in its
  transaction, from the `JournalBases` of the revision that its request read; bases of another
  revision are refused. A journal start counts the pinned commands of its zone and of the server,
  up to the bound and no further: a command for each place that the running revision reads, from
  the spans of the zone alone for the zone, a command for each place that does not read, and each
  pending row with no place yet, which will write one. At `zone_pinned` or `server_pinned` it is
  `PinnedZone` or `PinnedServer`. Every start then finds room in the audit: at `audit_rows` it
  prunes the oldest commands that can go, as many as it needs, through the walk of the prune of
  the audit, or it is `AuditFull` where too few can go within the walk, or more than 1,000 would
  have to. The time of `AuditFull` is when enough commands in the way can go, as the rows that the
  prune of the window takes leave the window: rows of the current era whose command is past
  `received`, of commands that no span pins. It is none where too few of them are, as where
  pinned commands, rows of an earlier era, rows that wait for the recovery, or rows of an era that
  the ledger has not had are in the way. A refusal writes nothing, a prune of the audit included.
  `admit_record_change` gives `RecordAdmission`: `Held` with the row where the row of the key
  answers, `Bound` with the first `RecordBound` that the start would meet, or `Admitted`. It runs
  the checks of the start, its handling of the row of the key, and its bounds through the same
  code and in the same order, in an IMMEDIATE transaction that it rolls back, a prune of the audit
  included. So it waits for a start on another connection, and reads what that start wrote. A
  key whose row waits for the recovery is `RecoveryOwed`. `JournalSpan` is exported with
  `JournalSpan::new`, so config builds the bases of each journal that the running revision reads.
  The constructor refuses an empty zone and a cut point below the base, which would pin less than
  the revision reads.
- `record_change_commands` gives the commands of a list that a row of `record_changes` names. It
  reads the column of the command alone, by its unique index, so a row whose other columns do not
  read is found too. The start of the server decides by it which command of a record change at
  `received` a row holds (task 6b).
- The ledger keeps no watermark of the clock. A clock that steps back makes a row that the prune
  has not deleted answer longer, and one that steps forward makes it expire sooner. Once the prune
  deletes a row, it answers no more, whatever the clock does after, and a repeat of its key starts
  a new change (ADR-161). That change is guarded against a writer that came between only where it
  sends a concrete version in `If-Match`. Without one, or with `*`, it can undo that writer's
  change.

As built in `config`, `record_answer.rs` writes the answers of a change by hand, and each class
keeps its fields in one order:
- A change: `command`, `result`, `version`, `serial` and `outcomes`. The result is `applied` or
  `unchanged`. The version is left out where a recovered `applied` has none, and `unchanged`
  always has one.
- A stored problem: `type`, `title`, `status`, `detail`, `rule` and `command`, then `list`, `index`
  and `excerpt` where one line caused it. The detail is cut to 1,024 octets at a character
  boundary. The line is the `RefusedLine` that the row keeps, so the body and the row quote one
  excerpt of 200 octets at most. The longest detail and excerpt, each octet a control character
  that JSON writes in six, still fit a stored answer of 16 KiB.
- `key-reused`: `type`, `title`, `status`, `detail`, `command` and `first`, with no `rule`, because
  the key and not the request is at fault. `first` holds the status and the body of the first
  answer, or `"pending"`.
- One table gives the title of each rule, and a test writes the table out. `version-moved` takes
  the title "The records moved", as the route of the records gives it.
- A stored body reads only where it is one JSON object, so a damaged row answers `row-unread`,
  a `500` that stores nothing, and never a body that is not JSON.
- An answer that stores nothing carries a rule token where the route answers it by name: `503`
  `unsettled` for a pending row of the key, `503` `recovery-owed` for a row that waits for the
  recovery, with a detail that follows what decides the change, the next start or a later build
  (task 10c), and `503` `ids-taken` where each id drawn names
  a command already. A `429` is `over-quota`, and the closed applier is `503` `stopping`. A `500`
  is `row-unread` for a row that does not read, `key-collision` for a row of another caller,
  `start-refused` for a start that the store refuses, or `internal`. The as-built text asked the
  maintainer to accept these tokens before task 10 answers them. None is stored in a row, so a
  rename later changes no data. The main agent chose them on 2026-10-24 while the maintainer is
  away, for the maintainer to confirm (plan of task 10, Q5). `row-unread` was `ledger-unread`
  until task 10c: the other keyed routes give `ledger-unread` to a `503` whose way on is to send
  the same key again, and a client that does that for a damaged row loops (Q6).
- `record_repeat` is the lookup before the lock alone, for the route before its place among the
  writers and where every place is taken (task 10c): a settled row of the same request answers,
  other lines under a settled row of the key are `key-reused`, and anything else goes on to the
  lock, so it holds nothing. A pending row goes on whatever its lines, so the lookup under the lock
  holds its zone; the lookup before the lock of each request shares this one rule
  (`before_the_lock`, review of task 10, R10A-3). `store_answer` is the answer of a `StoreError` of
  a start. The detail of `recovery-owed` follows the entry of the change in this process: the text
  of the task line where the next start decides it, and, where only a later build does (ADR-170
  point 1), that a restart of this build does not clear it. The entry is found by the key id that
  its command id carries.
- A stub of either kind is held, and is a stored `422` `kind`, whose detail names its kind. Only a
  name that no zone of an operator and no stub has is `not-held`.
- Every start passes the `JournalBases` of the running revision, taken under the lock by one
  function. For each zone of an operator that the snapshot serves, they name the journals that its
  chain reads, from the floor of the chain: the current one to its end, and each that a cut
  replaced through its cut point, until one reads nothing below the floor. A journal behind a
  remake, of a deleted zone or of an archive is named by none. A zone that the revision lists with
  no anchor pins its journals from 0, which is the safe error (ADR-162). The header of the journal of each
  zone is read under the lock and given to the chain, as the update path gives it, so a current
  journal that only its header names is read too (ADR-079), and the fallback from 0 takes it as
  well. Only a journal file proven missing is no journal. A record, a chain or a header that does
  not read, a file that cannot be looked at, and a header that names another zone are each a
  `503`, as the maintainer chose: one zone whose journal does not read holds every change of
  records back, so the answer names that zone and the cut or the remake that repairs it. A span
  that `state` refuses is a `500` with no row, never a span left out. A change that acts asks
  `admit_record_change` before `made_journal` (Decision 5, step 12 before step 13), with the same
  request and the same `now` as its start, and the bases read once for the request, which its start
  takes too, so a change past a bound makes no journal, and the start stays the authority. A start that meets a bound of the audit answers `503`
  `audit-full` and stores nothing: the pinned commands of the zone or of the server with
  `Retry-After` of one tick (Decision 10), and a full audit with the time that the start gives
  where it knows one (the task 10 line). The limits are those of Decision 10: an audit of 200,000
  commands kept 90 days, and 5,000 pinned commands for a zone and 50,000 for the server.
- The gates of step 6 run in the order of Decision 5, so the refusal that a key keeps is the first
  that the zone breaks: turned off, frozen, stopped or unsettled, `If-Match`, listed, and the
  journal. A bare `*` holds for whatever is current and reads no version, so it goes on where the
  version is not known, as a request with no `If-Match` does. A tag then answers `503`. An empty
  list holds for no version (RFC 9110 section 13.1.1, `#entity-tag`), so it is the stored `409`
  `version-moved` with no read of the version, where the version is not known too (task 10b,
  review of the plan T10P-003).
- The listed gate reads the chain of its own zone alone, so a listed zone whose chain the ledger
  cannot give holds back no change of another zone.
- The steps of the journal, the remake of a missing journal and the read of the held zones, take
  the change as `Writing::RecordChange`. It has no command row until its start draws its id, so no
  row of the ledger answers it, and no stand-in id is made for it.
- As built by 6b, a change that acts lands in steps 13 to 17 of Decision 5 (`ConfigManager::land`,
  `record_submit/settle.rs`): `made_journal` where the zone has none, the pending row at the next
  place of the journal with the bases that the admission read, the append at that place, the
  publish of `serve_append` that the update path shares, the quiet note for a zone with no
  policy, the version from a view of the new head that is built and not stored, and the
  settlement `applied`. The journal before the append (`Before`) and the change served (`Served`)
  have private fields, so only the open journal and the publish make them; `settle` checks an
  `applied` against both and against its pending row, and stops the zone where they differ.
- Where the process holds the serial witness, the serial of a change counts from the row of its
  apex, right after the engine and before the outcomes, the room and the checks count it. The
  row is written between step 13 and step 14, so a row that cannot be written gives a `503` that
  keeps nothing, and the same key can land later
  ([The Serial Witness](../12-zone-replication/01-serial-witness.md), task 11).
- Each result that does not settle is owed in this process (`OwedResult`): an append that did not
  settle, a settlement that the ledger did not take, a refused append whose settlement did not
  land, and a change served with no version known. Its head follows from what it keeps. A row
  settled otherwise, a key with no row and a place held stop the zone, whose reason names no
  command of tadoru. A pending row under the key of a request, of the same request or of another,
  that another writer started holds the zone of the row as `Owed::Started`.
- A panic inside a change of records is caught by `submit_record_change` (task 10d, review of the
  plan of task 10, T10P-001). It takes the lock of the applier again, whatever its poison, reads
  the row of its key whatever its window, and holds the zone of a pending row as a row that a start
  left (`Owed::Started`, the next start), or every zone where the row or the ledger does not read.
  A settled row, or no row, holds nothing. Then it answers `500` `internal`, which stores nothing.
  Before, a panic after the pending row left the row with no entry in this process, so the zone
  took a second change before a start decided the first.
- Deviations until the later tasks: an append that did not settle cannot be decided in this
  process (7b), and after a restart its pending row is held as a row that a start left, until the
  recovery of a start decides it (8a5a) or its replay settles it (8b1). A start that refuses after
  `made_journal`, which only a writer outside the lock can cause, leaves that journal empty, which
  fails safe.
- The crash points, after a restart, as the tests of 6b5, 8a5a and 8b hold them
  (`record_submit/crashes.rs`): after the journal and before the row, an empty journal, no row,
  nothing owed, the version as before, and the same key lands; after the row and before the
  append, the row settled `failed` by the next start with the stored `500` `not-in-journal`, which a
  repeat of the key gets, and the zone free (8a5a); a torn frame, cut by the replay of the start,
  and the row settled `failed` the same way (8b1a); a whole frame not published, served by the
  replay, and the row settled `applied` with the version that the view names (8b1d); a whole frame
  with its highest witness, likewise; and an `applied` row whose frame is gone, which the lost
  reading stops.
- The recovery of a start, as built (tasks 8a1a to 8a6, `record_recovery/`). After the commands
  with a revision, `recover` runs one set of steps (`between_passes`): the thaws of the running
  generation, the finish of the new journal of each zone of a row with a place, and the recovery of
  the rows (`rows.rs`). The rows come in one read (`placed_record_changes`), each decoded whole. The
  journal of each zone with rows is read once by the rule of the start, synced first, with the lost
  rule of the replay (`read_zone`). Whether a journal is of its zone is read once per journal, and
  a ledger that cannot say stops that zone until the next start.
  Every settled row of a zone is checked against it (`check.rs`) before any pending row of the zone
  is decided (`decide.rs`, `pending.rs`), and every row of every zone before any command is
  repaired. A row that disagrees stops its zone, and a ledger that cannot say which journal a row
  can change stops every zone (`stops.rs`, ADR-170 point 6). Every generation of the process and
  the replay of the start keep those stops, for a zone made again under its name too. Where the
  replay stops a zone as well, its reason names the reason of the start first. The pending
  rows of a zone that a check stops wait for the next start. Two pending rows stop their zone. A
  pending row whose settlement meets no row of its key stops its zone, and its command stays at
  `received`. A command of the prefix `records:` with no row whose frame a journal holds stops
  every zone whose journal holds it, in the generic recovery, which no longer activates it. Where
  the ledger cannot say which commands rows name, the start decides and repairs nothing. A row
  that waits holds its zone as `Owed::Started`, with what decides it (`Until`): the next start
  once its cause is gone, or a later build where the running revision does not read its journal.
  The cut and the remake take a zone that the recovery of a start stops (`way_out.rs`), by the same
  rules with no write, so the way out of ADR-170 point 7 works.
  The plan put the stops of a start in the replay alone; the build keeps them in every generation
  too, because the reconcile of the start publishes before the replay. A frame that a checkpoint
  folded into the files carries no digest, so a settled `failed` or `unknown` row whose frame was
  folded is not seen; no path of this build writes one. A journal that ends in a freeze with the
  digest of a change of records keeps its stop, because no journal command drops a freeze; only a
  frame made by hand gives that state.
- The settlement after the replay, as built (tasks 8b1a to 8b2, `record_recovery/after.rs`). A
  candidate, a whole frame of the change at its place, and a torn frame there, wait for the replay
  of the start (`Owed::Recovering`, from 8b1a), which settles them under its lock once every head
  of a zone that owes is held. A torn row settles `failed` where the replay cut the short frame
  (`Replayed::torn`). A candidate settles `applied` where the revision that the replay published
  serves its change (`unproved`: its place read through cuts alone, the replayed head in the
  current journal at or past it and past the floor, and the frame that the recovery read), and no
  other command holds its place. Its version comes from the files of the revision of its row, and
  from the history of its own journal up to its place (`version.rs`): the header of the file where
  the file is that journal, and else the header that a cut kept, with the replacement of that
  journal from the ledger. The view and the recovery read one rule of the head of a version
  (`head_in` and `version_with` of `view.rs`), and the recovery reaches it through
  `version_in_record`. Only a record that the ledger does not hold, or that does not decode, gives
  `applied` with no version. A store error keeps the row pending. The zone gets its replayed head
  back where the replay serves it and no entry holds every zone, and then the entry goes. Where the
  start held another command of the zone beside the row, that command holds the zone. A row that
  does not settle waits for the next start. The zones that the settlement stops join the stops of
  the replay, so `record_raised` keeps their base. The tests of 8b2 hold the recovered answer to
  the answer of a landing in a copy of the same root under the same command id.
- The try of an owed result, as built (tasks 7a1a to 7a4, `record_submit/settle/owed.rs`).
  `try_owed` tries what a zone owes: a settlement `applied` or of a refused append is written again,
  and a change with no version known gets its version from the files of the revision of its row, at
  the head that the try puts back, with no head set. Where the ledger takes the settlement, the head
  goes back only under the revision of the row; else the ledger alone is written and the head stays
  `Unsettled` until a start. Where the ledger disagrees, the zone stops. A zone that no longer holds
  the journal of the result settles the ledger alone. The writers of a journal that make no
  generation try right after their lock (`tried_barrier`, `tried_refusal`): a client update and an
  ACME record before `wanted`, a change of records at step 1, a freeze at its first lock, and the
  prune at both of its locks. Every generation tries every owed result with its lock, in one step:
  `hold_applying_tried` takes the lock, tries, and gives `AfterTry`, the lock after the try. Each
  generation under it takes a `Tried` of its own (`AfterTry::generation`), which names its manager
  and which `apply_locked` takes up. The first is the try that came with the lock, and each later
  one tries again, so each command of one pass of `apply_all` tries before it runs. These
  generations take it: `submit`, `submit_on`, `submit_if_changed`, `apply_all` before its decision,
  the checkpoint by hand, the freeze at its second lock, the thaw, and the tick of the checkpoints.
  The checkpoint by hand, the freeze and the thaw then ask the barrier of their zone
  (`owed_refusal`), and the tick answers a due zone that its try stopped as stopped, and refuses a
  due zone that still owes, each before any read of it; today it keeps that refusal as a failed
  checkpoint, which waits for the hour of a retry (7a3c). The checkpoint with the server stopped
  takes `hold_applying_tried_for`, which refuses its zone where it owes a result before the try, so
  it calls no settlement for that zone. Right after the lock and before anything is tried, it checks
  again that no server runs, so a writer that published while it waited is seen. A start finishes a
  staged command with no try, and that is safe: it runs before this process makes any change of
  records, so it owes no result yet. A generation whose try leaves a result owed goes on, and holds
  the zone. A row that a start left and an append that did not settle are not tried in this process
  (8a, 8b and 7b). The plan had the token come with the lock. The first build made it apart, and one
  token stood for a whole pass of `apply_all`; review found both.

`POST /api/zones` follows the same rule. A primary without a `records.zone` in the request gets one
with the SOA and the NS set of the defaults (`08-zone-defaults.md`). A static stub needs its NS set
and its addresses in the request. A learned stub writes `zone.toml` alone, in a `Batch` of one. As
built, the request says `"kind": "stub"`, and names `servers`, each a name with its addresses where
it is inside the zone, or `primaries`, as `zone.toml` takes them. The kind comes first, from which
keys are there, an empty list included, and then the bounds of the lists of that kind. Each name is
absolute and in ASCII, with an A-label for a label outside ASCII, and the route writes it in its
presentation form, in the case of the request. Each primary goes in as one TOML string, so no text
of the request becomes a line of a file. The applier then checks the files as it checks any zone:
a primary over TLS, or an address of a server outside the zone, is a 422 from the configuration. The
socket's peer credential makes a stub as it makes a primary (ADR-152). `DELETE /api/zones/{id}`
deletes a stub as it deletes a zone: one `Batch` of the files that the running revision records in
its directory, `zone.toml`, and `records.zone` where it is a static stub. The task of the learned
stubs in the binary then deletes the `stub.zone` of a learned stub and forgets its servers, as for
any stub that leaves the revision. The socket's peer credential deletes a stub under ADR-087, as
ADR-152 says for the deletion of a stub. `tadoru zone delete`, which sends the route, deletes a stub
too, as the maintainer decided on 2026-10-21. A deletion that checked a primary against a revision
that another writer moved checks again, so it deletes the files of the revision that runs. A
record change is a `Payload::RecordChange` with origin `Api`, and it goes through the journal path
of an update, under the same lock (ADR-095). A change of a static stub, or of a primary with
`$INCLUDE`, is refused, because those zones take hand edits alone. A change that adds, removes or
turns off an ANAME is refused too. ANAME has no wire form for the journal, and the flattening task
follows the revisions of the configuration (`03-aname.md`). An ANAME changes through a hand edit of
the file.

`If-Match` carries the entity tag of the read for the routes that change files, as for every
other file. A record change carries the version of the inputs of the zone instead, which `GET /api/zones/{id}/records`
returns, and which only a change of that zone moves (ADR-095 Decision 7). The serial is not that
version, because a hand edit of a static zone can change records and keep the serial. A change
against a version that is no longer current is a stored `409 version-moved`, because the records it
started from moved.

The commands follow the routes: `tadoru zone list`, `create`, `delete`, `records`, `change`,
`enable` and `disable`.

As built, `tadoru zone list`, `create`, `delete`, `enable` and `disable` go to the running server
over its socket, and refuse with no server. 07 asks for no offline form. They send no
`Idempotency-Key`. `enable` and `disable` read the zone, send the change against the entity tag
of that read as `If-Match`, and the server decides whether it changes anything. `create` and `delete`
send none, and after the refusal of a zone that exists or one that is gone, they say that the change
sent before can have landed (ADR-087 point 3). `create` also says that the id can name a stub zone,
which it does not make. `delete` deletes a stub too, and names a stub only where an older server
refuses one with a 404 that names it. `zone list` prints the kind of each zone and a frozen zone with the time of its
freeze in UTC. ADR-087 point 3 says that a retry of `tadoru zone enable` or `disable` after a change
that landed gets `409`. As built, the retry reads the zone again first, so it sends the revision
that holds the change, and the server finds that the change changes nothing: the command says that
the zone is on or off already. A `409` comes only where the configuration moves between the read and
the change.

As built, `tadoru zone records` reads `GET /api/zones/{id}/records` over the socket in pages. The
first page names no version. Each page after it starts at `next` with the version of the first, so
the pages come from the same records. A `409 version-moved`, or a page of another version, starts
the read again from the first page, three times at most. The command then says that the version of
the records of the zone moved while it read them. The version moves with a change of that zone alone, so a
change of another zone does not end the read. A page that does not read is refused, and so is a
`next` that is no number or not ahead of its page. The command prints one line for each record, a
record turned off as its `;off` line, and `--json` the pages joined into one answer. On a 404 it
reads the zone. A row of the kind `stub` names the stub and where its servers are, and any other
404 gives the words of the server and says that the id can name a stub.

As built, `tadoru zone change <id>` reads `GET /api/zones/{id}/records?limit=1` and takes the `ETag`
of the answer as the version. It sends `POST /api/zones/{id}/records` with that tag as `If-Match`.
The key has 16 random bytes from `ring`, as the key of `zone import` has, and the prefix
`zone-change-`. No message shows the key. `--add`, `--remove`, `--off` and `--on` each take one
record. `--ttl` takes the owner, the type and the seconds. All five can repeat, and they fill `add`,
`remove`, `turn_off`, `turn_on` and `set_ttl`. A list with no line stays out of the body. The command
refuses a run with no option, and a lifetime outside 0 to 2147483647, before it sends anything.

A run tries four times at most, with the same key, body and `If-Match`. A 503, a 500 that no row
keeps (`internal`, `row-unread`, `start-refused`) and a lost answer ask for another try. A stored
500 (`unknown`, `append-refused` and the others) ends the run. The route asks for a new try after a
429 too. The command does not send a 429 again, because its wait is usually long, and it prints the
wait. `socket::Answer` carries `Retry-After` as seconds. A try waits that long, one second at least.
If the server asks for more than ten, the run stops and prints the wait. The read of the version
follows the same rule.

The command never says that nothing landed after a 500, or after a try that lost its answer. The
change can have landed then. A 503 that names the change of this run (`still-writing`,
`recovery-owed`) means the same. The error names `tadoru zone records <id>`, and says that a run
again is safe. A 409 `version-moved` says that the records moved since the read. A refusal of a rule
names the option and the number of the line. On success the command prints what acted, the serial,
and the lines that were in effect already. It reads a 200 in full: a result other than `applied` or
`unchanged`, and a list with fewer outcomes than lines, are errors. Any refusal exits with code 1,
as for the other `zone` commands.

### The time a record last changed (ADR-307)

Each record of a zone of the operator has the time that it last changed on this node. The records
table of the console shows it, and `tadoru zone records` prints it. The time is a note for a
person. Nothing in the server decides on it. The promise is the exact time or none: for every
failure that the store can find, a lost write, a crash, a damaged file or a gap in the history, the
record has no time. The one exception is a flipped bit inside a stored value that still keeps every
rule, which can show a wrong time, as in every SQLite store of this server ("A damaged store"
below).

**What a change is.** A record is its identity: the owner in any case, the type, and the canonical
data, as `zone::record_key` gives it. A zone holds each identity once, so the identity names one
record. The time moves where the record is added, where its lifetime changes, and where it is
turned off or on. A change of the data is a removal and an add, so the new record has a new time. A
change of the case of a name alone keeps the identity, the lifetime and the off flag, so the time
stays. A refresh of aging moves the `;refreshed=` mark alone, and the time stays. The SOA has a
time of its own, which each change of the serial moves.

**Whose time it is.** Whole seconds since 1970, in the range of `Refreshed`. A change with a time
outside it, such as a clock before 1970, writes no time: the rows that it would set are deleted, so
its records show no time rather than the time before the change.

| Change          | Time                                                                       |
| --------------- | -------------------------------------------------------------------------- |
| A frame         | the `time` that its writer stamped in the frame, today the applier of this node |
| A generation    | `received_at` of its command in `control.sqlite`, written before the pointer moves |

So a hand edit has the time at which the server took the edit, which is later than the save of the
file. With the server stopped, it is the time of the start that took it. `finished_at` is not
used, because the recovery of a start writes its own time there. A frame that a cluster carries
keeps the time of its writer, and a generation has the time of each node. Two nodes do not promise
one time.

**The store.** `record_times.sqlite` in the state root, in the module `state::record_times`, in WAL
mode with `synchronous=NORMAL`. It is derived state: it goes, and only the times go.

| Table    | Columns                                                                 | Key             |
| -------- | ----------------------------------------------------------------------- | --------------- |
| `times`  | zone id, digest of the identity, lifetime, off flag, time               | zone id, digest |
| `points` | zone id, records version, revision, identity of its record, digest of the files of the zone, journal id, sequence | zone id |

The digest is `blake3` over a fixed encoding: the tag `tadoru/record-times/1`, then the key of the
owner, the type and the canonical data, each after its length as four bytes in network order. The
tag has no length. The key of the owner is each label after its length byte, in lower case, with no
root byte, as `zone::record_key` writes it. The type is its two bytes in network order. An ANAME line
has no type number (ADR-068), so it takes the reserved type 65535, which no record of a zone has
(a zone file and the replay refuse it), and its data is its target in lower case wire form. The
lifetime of an ANAME set is outside the identity, as for a record. The state of an ANAME line has
the lifetime of the ANAME set of its owner, the smallest lifetime of its lines, as the zone keeps
it. So a new lifetime of a line above the smallest moves no time, and a line with a smaller
lifetime moves the time of every ANAME line of its owner. The schema version of the store names the
version of the encoding.

The row of `points` is the point of the times: the place in the history of the zone that its rows
match. Each field has a job:

- The records version (ADR-095 Decision 7) says whether the rows are the records of a view. It
  moves with a change of the zone alone, so a change of a setting keeps it.
- The revision and the identity of its record (ADR-099) say which generation the rows follow, for
  the repair. The identity tells two records of one revision number apart.
- The digest of the files, the journal id and the sequence say where in the journal a repair
  resumes. A zone with no journal has no journal id, and its sequence is 0.

**The commit points and their order.** A change commits at the marker that already decides it.
For a frame it is the append, as the start reads and settles it (ADR-095). For a generation it is
the rename of `generations/current`. Then, still under the lock of the applier:

1. The applier writes the rows of the change and the new point in one transaction.
2. It publishes the view (`publish_view`, `crates/config/src/command/view.rs`).

A crash before step 1 leaves the point behind its head, and the repair mends it. A frame that the
start does not settle leaves a point that is not on the path to the head, and the repair takes
rule 3.

As built (task 3), each writer queues what it did under the lock of the applier, right after its
commit marker, and the drain writes the queue as the lock goes, before the view is published. So
the order holds for every writer. A known zone with a point whose point moved with nothing queued
for it is unrepaired rather than show a wrong time. A manager that the server start did not open
the store for, such as the command line with the server stopped, writes nothing, and the next
start judges the points.

**The writer.** The command applier of `config` alone writes the store.

| What changed the zone                 | Rows                                                         | Time                     |
| ------------------------------------- | ------------------------------------------------------------ | ------------------------ |
| A frame of the journal                | from its lists, as below                                     | the `time` of the frame  |
| A generation of new files             | the diff of the zone before and after                        | the time of the generation |
| A rollback, a thaw or a base          | one diff, of the zone before the generation and after its frame | the time of the generation |
| A checkpoint                          | none: the records stay the same                              | none                     |
| A generation that leaves the zone     | none, and its point moves to the new revision                | none                     |
| A zone deleted                        | every row of the zone, and its point                         | none                     |

A frame changes the rows by its lists. The identities that its lists name are judged by their
lifetime and off flag in the zone before the frame and in the zone that the frame gave, never
against the store, so a record with no row never takes the time of a refresh. The replay decides
the zone after, in the order of the lists, so an add of a record held off changes nothing, and one
identity can take more than one entry, such as a turn off and then a deletion while off. A frame
that does not apply has no zone after, and no rows. The rules below are what that gives:

1. An identity takes the state that the replay leaves it in: a removal and an add of one identity
   give the state of the add, except that a turn off and then an add leave it off, because an add
   of a record held off changes nothing. Where that state is the state before, no row changes;
   another lifetime sets it and the time.
2. `Removal::Deleted` and `Removal::DeletedWhileOff` delete the row.
3. `Removal::TurnedOff` and `Addition::TurnedOn` set the off flag and the time.
4. `Addition::New` and `Addition::AddedOff` of an identity that the zone did not hold add a row.
5. An `Addition::New` of an identity that the zone serves at the same lifetime is a refresh, and
   changes no row.

This covers each writer of a frame: a dynamic update, a change through the record route, a record
of ACME, and a sweep of aging. A freeze changes no record, so it changes no row. Its point moves
all the same.

**A write that fails.** A full disk or a store that stops reading never fails the change. The log
takes one warning for the zone. The zone is marked unrepaired in memory, and its point stays where
it was. The applier drops the map of the zone from memory at once, so the view that it publishes
after the failed write holds no map for the zone. Its later changes write no row, and its records
show no time, whatever version the zone reaches, a version of the point included. Before a checkpoint, a prune
or a generation that changes an unrepaired zone, the applier tries the repair first. Where the
store still fails, that step runs all the same, and the next repair can then find no exact source
and drop every time of the zone.

**The repair.** A start runs it for each zone after its recovery has decided the running revision
and the heads, and before the first view. The next change of an unrepaired zone runs it under the
lock. It gives exact times or none, by the first rule that applies:

0. The records version of the point is the version of the zone, the journal id and the sequence of
   the point are the head of the zone, and no generation since the revision of the point changed
   the files of the zone. The last holds where the revision of the point is the current revision.
   Otherwise the repair reads each revision from the point to the current one from its generation
   record, and each must hold the digest of the files of the point for the zone. A revision that
   the prune removed proves nothing, so the rule then fails. The rows stand, and the point moves to
   the current revision. The version alone is not enough: a generation that changes the zone and a
   later one that puts the same records back give the version of the point again, and the rows are
   then older than the change.
1. The journal of the point is the current journal, the digest of the files of the point is the
   digest of the files of the zone, and the sequence of the point lies between the base and the
   head. The replay from the files gives the zone before each frame after the point, and those
   frames give the rows at their own times.
2. The revision of the point is the parent of the current revision, the current revision changed
   the files of the zone, and the head of the point is the head that the current revision records
   for the zone. The diff of the zone at the point and the zone now gives the rows, at the time of
   the current generation. A rollback, a thaw and a base pass as one change.
3. Otherwise the zone loses every row, and its point moves to its head. A checkpoint or a prune
   between, a cut, a remake, a lost journal, and a point that is not on the path to the head are
   such cases.

The repair does not cross a checkpoint. That needs the zone at the point, which only a replay from
an older generation gives, for a path that only a failed write takes. A zone that the start finds
in no revision loses its rows.

**A restore.** `tadoru restore` deletes `record_times.sqlite`, then `record_times.sqlite-wal`,
`record_times.sqlite-shm` and `record_times.sqlite-journal`, first, under the mark
`restore-unfinished`, before it replaces any file. The `-journal` is not in ADR-307: the store is in
WAL mode, and a switch of the journal mode that a crash cut short leaves one, which SQLite would
replay into a store that opens beside it.
A restore that a crash cut short deletes them again. A crash between the deletes leaves side files
with no store, which the next start moves aside, as below. After the restore every time is unknown.
The preview lists the names that stand, and a restore refuses an archive that names one of them, in
any case, so no archive puts a time back.

**A damaged store.** The start reads the whole store before it publishes any time:

- the application id and the schema version
- `PRAGMA quick_check`
- each row: a valid zone id, a digest of 32 bytes, a lifetime from 0 to 2147483647, an off flag of
  0 or 1, and a time in the range of `Refreshed`
- each point: a valid records version, revision, identity, digest of the files, journal id and
  sequence

Any failure makes the whole store damaged, and so does a schema of a later build. The server
starts, and every time is unknown. The move is safe at each step after a crash:

1. The start closes the store and renames `record_times.sqlite` to `record_times.sqlite.damaged`,
   or `.damaged.2` and on. The live name is then free, so no later start opens the damaged file as
   the store.
2. It renames `record_times.sqlite-wal` and `-shm`, where they exist, to the same name with `-wal`
   and `-shm`, and syncs the directory.
3. It makes the new store as `record_times.sqlite.new`, writes its schema, closes it, renames it to
   `record_times.sqlite`, and syncs the directory.

Before it opens the store, each start deletes a `record_times.sqlite.new` with its `-wal` and
`-shm`, from a step 3 that a crash cut short. Where `record_times.sqlite` is missing, it moves a
`-wal` and a `-shm` that remain aside under the next free `.damaged` name, before it makes a new
store. SQLite reads a `-wal` beside a store as the log of that store, so a new store must never
open beside the side file of another. A missing store is not damage: the start makes a new one by
step 3, and every time is unknown.

The checks find every store whose structure or values break a rule. The schema holds the same
rules, as `STRICT` tables with a `CHECK` on each value, so only a damaged page holds a value that
breaks one. A store that does not read for a cause outside the file, such as its permissions or
the disk, is not damage: it stays in place, and the server runs with no times until it reads
again. The checks do not find a flipped bit inside a value that still keeps every rule, such as a
time or a lifetime, because SQLite keeps no checksum of a page. That bit is the one exception to
the promise of the exact time or none. It holds for every SQLite store of this server, and the
times keep no checksum of their own.

**The read.** The applier keeps the rows of each zone in memory, as one shared map per zone with
the records version of its point. A change makes a new map for its zone alone. The `ZoneView`
publishes the maps, and its key of a build (`Built`) counts the changes of the times, so a repair
or a failed write builds a new view. `GET /api/zones/{id}/records` gives a time only where both
hold:

- the records version of the point is the version of the zone in the same view
- the lifetime and the off flag of the row are those of the record on the page

Otherwise the field is absent. So a page never takes a time from other records, and a row that
drifted from its record shows no time. A read opens no SQLite.

**The fields.** `RecordLine` carries:

- `modified_at`: the time of the change, in seconds since 1970. Absent where the time is not known.
- `refreshed_at`: the time of the `;refreshed=` mark of a record that ages (ADR-156), in seconds
  since 1970. Absent on a record that does not age. It comes from the times that the zone already
  holds (`Zone::time_of`), so it needs no check of a version, and one version gives one value.

A time is never `null` and never 0. `modified_at` is not part of the records version. `refreshed_at`
is part of the files of the zone, so a refresh moves the version and the tag, and one version gives
one `refreshed_at`. The entity tag stays the records version, strong. It names the records, not the
bytes of the body, as each page of one version already shows with one tag over other bytes. For one
version `modified_at` changes only after a failed write, a repair or a restart. The route answers no `If-None-Match`, so no client
reads a cached time through the tag. A weak tag is not used, because `If-Match` compares strongly.

**The command.** `tadoru zone records` ends the line of each record that has a time with a comment,
`; changed 2026-11-01T10:00:00Z`, in UTC. The output still reads as a master file. A record with no
time has no comment, and `--json` gives the fields as the route gives them.

**Costs and limits.** The store holds about 100 bytes for each record with its key, about 10 MB for
a zone of 100,000 records, and the view holds about the same in memory. Each change adds one
transaction under the lock of the applier, and copies the map of its zone, as the change copies the
zone itself. Records from before this build show no time until they change. So do all the records
after a restore or a damaged store, and the records of a zone that took rule 3. A wall clock that
jumps gives the times of that clock.

## Tasks

- [x] `kind`, `enabled` and the stub keys in `zone.toml`, read and checked by `config`. `secondary`
      refused with a message that names phase 12's feature, without the number.
- [x] A zone that is off: checked, not served, and its names routed to the next class.
- [x] The `;off` line in the reader, the list of records turned off, and the rules they do not
      satisfy.
- [x] The flag of a removed record in the journal transaction, and the `;off` line in the checkpoint.
- [x] The static stub: the reader and the checks of its `records.zone` (`zone::StubServers`), read
      by `config` before the stub refusal.
- [x] The learned stub: the timers and their bounds, its states, and the text of `stub.zone`
      (`zone::StubTimers`, `zone::LearnedStub`).
- [x] The exchange of a learned stub with one primary (`zone::Learning`).
- [x] A restore checks a `[[forward]]` of a generation of its history without the check against the
      zones at its files where the forward is below the name of a zone, as `check_set_of_history`
      checks a stub: `cross_file::check_history` relaxes only the check of a forward inside a zone
      whose files lack a cut there, and runs the other checks of the zones on every zone at its
      files. A forward at the name of a zone is still refused.
- [x] The refresh task of a learned stub: its timers, the durable write of `stub.zone` through
      `config`, the load at a start, and SERVFAIL to the walk past the expire.
- [x] The stub zones of a revision and their rules beside the zones of the operator
      (`zone::Stubs`).
- [x] The route of a stub (`Route::Stub`).
- [x] An alias that leaves a stub is chased on the route of its target.
- [x] The refusal of a stub and a `[[forward]]` at one apex, in the cross-file check of `config`.
- [x] The walk from a stub, with its start pinned, and the delegation store per route
      (`resolver::StubWalk`).
- [x] The address of a server outside a stub through the ordinary route
      (`resolver::stub::Outside`), which asks about no private name of this server.
- [x] The walk of a forward-mode server for the stub zones alone (`pipeline::WalkBase`).
- [x] A server of a stub named under a private name of this server (a zone of the operator, a
      `[[forward]]` or another stub) gets its address by the route of that name, rather than being
      passed over.
- [x] `dnssec` and `rebind_protection` of a stub. Under a stub with no primary zone above it, chain
      questions go to the walk of the stub, and the DS question at its apex goes to the route above
      it (`01-zone-lookup.md`).
- [x] A probe of a negative trust anchor whose trust moved while it ran decides nothing. A refresh
      of a learned stub, a change of the zones and a change of the trust anchors come with no
      revision of the file, so the NTA task does not drop its round. At its start the probe notes
      what it rests on (`ProbeTrust`). That is the route it asks, with its servers, its trust
      epoch and its chain store, and the chain store that judges its replies. It is also the trust
      anchors with the count of their changes, and the route of each DS and DNSKEY question at the
      suffix and above it. Where the policy in force differs at its end, the probe is `Failed`. A
      policy built again with the same routes leaves it as it is
      (`07-dnssec-validation/04-trust-anchors.md`). The plan of the alias probe found the gap.
      Review made the count of changes a read of a sequence lock, and made a reply of the
      upstreams that holds an alias fail the probe, as one of a stub does.
- [ ] The walk of a stub keeps the NSEC and NSEC3 proof of each restart, so a wildcard alias under a
      validating stub is not Bogus for want of its proof. Today the restart drops its evidence, the
      exit at a name outside the stub writes none, and `Collected` holds records alone. The plan of
      the alias probe found it (NP0-006). Parked on 2026-10-22 at the maintainer's call: today such
      a name answers SERVFAIL, which fails safe. The plan pass found two blockers. Each proof must
      stay bound to the reply that gave it and to the signer of the wildcard set it proves, so a
      proof of a parent zone never proves a wildcard of its child. The open decisions:
      - The walk from the root, whose fresh answer also lacks the proof of a restart.
      - The policy on the wire for two proofs that collide at one owner and type.
      - Any new limit on the proofs of one chain, and what an operator sees past it.
      - What a stub that validates nothing sends a client that sets DO.
      - Whether evidence can be pooled across replies at all. `01-chain-of-trust.md` rules it out
        today.
- [x] A validating `[[forward]]` gets a new chain store where the route above its suffix
      changes, as a stub does (`renew_chains`). The route above each validating forward is in
      `AnswerIdentity`, so a change of it moved the cache generation
      (`Policy::routes_above`, `DnsService::settle_generation`). Review of the stub `dnssec`
      found the old links kept. Review of the first fix found a flush after the store unsafe.
      ADR-153 replaced the move of the generation with the trust epoch of the forward, and
      `settle_generation` is gone.
- [x] A trust epoch of a validating forward, task 1 (ADR-153): `core` and `cache`: the part of a
      forward in the cache key (`PartRoute::Forward`) and `Via::Forward(suffix, epoch)`, read by
      the browse, its totals, a denial above a name and the spans. A forward that does not
      validate stays in the shared part.
- [x] A trust epoch of a validating forward, task 2: `pipeline`: the forward reads and writes its
      part at its epoch, which a new chain store moves, each new epoch from the issuer of the
      cache (`Cache::next_epoch`, for a stub too), so a refresh that gives other servers to a
      learned stub above it leaves the rest of the cache. The tailored store and the browse
      follow. This takes away the cost that review FE2-003 left. `DnsService::settle_generation`
      is gone.
- [x] A trust epoch of a validating forward, task 3: `cache`: the snapshot keeps the part of each
      validating forward at its epoch (version 4), with every name of its answers, an alias out
      of its suffix included.
- [x] A trust epoch of a validating forward, task 4: docs: ADR-153, and the texts of this file, of
      `06-advanced-cache/03-persistent-cache.md`, of the glossary and of the manual.
- [x] `Policy::local_answer` and `LeadsTo::of` read a name under a stub by its `rebind_protection`,
      as for a forwarded suffix.
- [x] The route of the stub in the cache key of its answers and of its chased aliases, and the cache
      snapshot leaving the entries of a stub route out (`tadoru_core::Partition`,
      `Forwarder::partition`). `a_cached_public_alias_is_not_joined_with_a_set_of_a_stub` and
      `a_tailored_answer_into_a_stub_is_not_stored` hold it. The second takes the place of
      `a_tailored_answer_keeps_no_set_of_a_stub`, because the outside reading of an ordinary answer
      into a protected stub serves its address (below, "Rebinding").
- [x] The browse of the cache API reads the part of the stub of each name, so it lists the entries
      and the cuts of a stub. `DnsService::survey` routes the name as a query does, reads the part
      of its stub at its trust epoch and the cut from the store of the walk of the stub, and names
      the apex in `stub`. The names below and the totals read every part and every store of cuts.
      A denial of the whole name in the part of the DS set shows as a DS entry of kind `no-name`.
- [x] `Via::Stub(apex)` for the spans of aggressive NSEC under a stub.
- [x] Each stub in `AnswerIdentity`, so a change of its servers, its `rebind_protection` or its
      `dnssec`, or a stub turned on or off, moves the cache generation, and the snapshot form moves
      to 5. Its `rebind_protection` also joins the rule of `dropped_after` in the pipeline, so a
      change drops the flattened sets of ANAME owners (`03-aname.md`). A trust epoch per stub keeps
      the answers and spans of an old chain store unread (`Partition::at_epoch`, `Via::Stub`).
      `a_stub_that_turns_protected_or_off_keeps_no_private_answer` and
      `turning_on_the_protection_of_a_stub_drops_the_flattened_sets` hold it.
- [x] The files of a zone by kind, in `config` and in `POST /api/zones`. `config` refuses a learned
      stub with a `records.zone` or another master file, and a primary or a stub with no
      primaries without a `records.zone` (`the_kind_decides_the_files_of_a_zone`,
      `a_static_stub_is_read_and_checked`). `POST /api/zones` takes `"kind": "stub"`: a static
      stub with its `servers` gets `zone.toml` and a `records.zone` of its NS set and addresses,
      and a learned stub with its `primaries` gets `zone.toml` alone. A key counts where it is
      there, an empty list included. A stub with both lists or neither, a key of a primary on a
      stub, a key of a stub on a primary, an empty list of a stub, a list past its bound and a
      name outside ASCII are a 422 that writes nothing, and a viewer and a caller with no
      credential write nothing either. The socket's peer credential makes a stub too (ADR-152).
      A primary keeps the identity of its command from before, and every other request names
      each key it holds.
- [x] `DELETE /api/zones/{id}` of a stub zone: one `Batch` that deletes its `zone.toml`, and its
      `records.zone` where it is a static stub, while the `stub.zone` of a learned stub goes as it
      goes when a stub leaves the configuration. The route takes the files that the running
      revision records in the directory, as for a zone, with its auth of today (ADR-087, as ADR-152
      says for the deletion of a stub), and a viewer and a caller with no credential write
      nothing. `tadoru zone delete` deletes a stub with it, as the maintainer decided on
      2026-10-21. A key of a deletion answers its first deletion where the id names a zone of
      another kind now.
- [x] The primaries of a learned stub take a loopback address, such as `127.0.0.1:53`, because
      `zone.toml` reads them as a `[[forward]]` destination (`check::destination`). A static stub
      refuses one in its `records.zone`, because the walk sends no query to this machine
      (`dns_proto::ip_net::sendable`). The refresh of a learned stub asks its primaries over its
      own exchange, and the walk asks only the servers that it learned, which the rule of
      `sendable` already holds. So a loopback primary works, as a resolver on the same machine
      does for `[[forward]]`. The maintainer kept it on 2026-10-21, and `manual/zones.md` says why
      the two rules differ.
- [x] `Policy::offers_recursion` counts the stub zones, for the RA bit and the recursion gate.
- [x] Serving a static stub, which takes out the stub refusal. It comes after the route, the cache
      key, the rebinding rule, `Via::Stub` and `AnswerIdentity`, so no answer of a stub reaches the
      public cache.
- [x] `tadoru_core::Forward` holds `Forwarder` values, and `[[forward]]` reads `tls://`, `https://`
      and `quic://`. This closes the open task of `08-encrypted-transports/04-encrypted-forwarders.md`.
- [x] `GET /api/zones` and `GET /api/zones/{id}`: each zone of an operator with its kind, its state
      (dynamic, frozen or static, with the time of a freeze), what it answers where it is not served
      as usual, its serial and its counts, read from the view of the zones with no lock. This closes
      the task `GET /api/zones` of `03-config-store-and-api/09-http-api.md`.
- [x] `POST /api/zones` for a primary, one `Batch` of `zone.toml` and the `records.zone` of the
      defaults (`08-zone-defaults.md`), with each refusal of the defaults as a problem, and
      `DELETE /api/zones/{id}`, with `409 Conflict` on a frozen zone under the lock of the applier.
      This closes the tasks of `POST`, `DELETE` and the `Batch` in
      `03-config-store-and-api/09-http-api.md`, and the task of `POST /api/zones` in
      `08-zone-defaults.md`.
- [x] `PATCH /api/zones/{id}`: a `Set` of `zone.toml` with `If-Match`, and `409 Conflict` on a
      frozen zone under the lock of the applier.
- [x] `GET /api/zones/{id}/records` in pages, with an opaque version of the records that the cursor
      of the pages reads, and `GET /api/zones/{id}/export` as a master file.
- [x] A strict mode of the apply of an update in `zone`, which names each record that an update
      ignores and its rule, with a property test against the mode of RFC 2136.
- [x] The record change of ADR-095, task 0: Documents: ADR-095 in the ADR log, the texts of this
      file that ADR-095 replaces, the notes of `09-http-api.md`, the prune of
      `10-dynamic-updates-later.md`, and the exit criteria of phases 12 and 14.
- [x] The record change of ADR-095, task 1: `config` and `api`: the version of the inputs of a zone
      (Decision 7). The digests of the files of its directory, the base, and the head with its
      history. The base is the base of the marks where they name the journal, else the base of its
      header. The `ETag` of `GET /api/zones/{id}/records` and the cursor of its pages carry it. The
      paragraph of the version above, and the as-built text of `tadoru zone records`, say what it
      names. Tests: a change of another zone and a first journal leave it, and a change of the zone
      moves it. A property test holds that two states with one version replay to the same records.
- [x] The record change of ADR-095, task 2a1: `state`: `record_changes` and its `CHECK`s in
      migration 9, with the place of each result and the stored answer of at most 16 KiB. A test
      of every result with every set of its columns that a result can leave empty, against the
      table of Decision 6, and a test of the bounds of each column. Its row in
      `05-storage-layout.md`. Nothing writes it yet.
- [x] The record change of ADR-095, task 2a2: `state`: the triggers in migration 10. Tests
      that an insert starts pending or settled with no journal, after its command at the state that
      follows the result, that the state of a command moves with its result alone through every
      method that moves a state, that a pending row settles once at its place, and that the
      triggers stand after the last migration.
- [x] The record change of ADR-095, task 2b1: `state`: the types of a row, of its result and of
      its answer, each with its bounds, and the read of a row by its key, in the window, which
      holds each column to its bound and its result. Tests that each result reads back as the
      ledger holds it, inside its window and not past it, that a pending row has no end, and that a
      row that breaks a rule is unreadable inside its window and none past it.
- [x] The record change of ADR-095, task 2b2: `state`: the inserts of a settled row and of a
      pending row with the rows of `commands` and `command_zones`, and the delete of an expired
      row of the same key, with its row of `commands` where it was `unchanged`. A new draw of a
      command id that is taken, with an injected collision. The cut of texts at a character
      boundary.
- [x] The record change of ADR-095, task 2b3a: `state`: `settle_record_change` of a key and its
      command, with a builder of the settlement from the pending row read in its transaction, the
      holder of the place read first, the witness of `applied` in `journal_places` and
      `journal_highest`, then the result and the answer, then the state of the command, in one
      transaction. A key with no row of the command is `Gone` before the builder runs. A second
      call compares the canonical settlement, problem included, and writes nothing, and one that
      differs is `Otherwise`. Tests of each result, a place that another command holds, for
      `applied` and for `failed` and `unknown`, the highest raised, an abort at each statement, a
      second call, two stores, and a late settlement beside a start of its key.
- [x] The record change of ADR-095, task 2b3b: `state`: the list of owed record changes for the
      recovery, with each row that does not read as its error, and the repair of an `applied`,
      `failed` or `unknown` row whose command stayed at `received`, by its key and its command,
      with a fixed problem. The read holds the state and the problem of the command to the result.
      A start of a key whose row waits for the repair is `RecoveryOwed`. Tests of each result, of
      each pairing of a state and a problem, of each row that the repair refuses, of a damaged row
      beside the others, and of the order.
- [x] The record change of ADR-095, task 2c1a: `state`: migration 11, whole, with
      `counts_shared_quotas`, the era of each row and the current era, and the indexes of the
      counts and of the prune, whose queries come with 2c1b and 2c2. `counts_shared_quotas` is
      `DEFAULT 1` for the rows of migration 10. The start sets it from config, and it never
      changes. The start copies the current era into its row, and the era of a row never changes.
      Triggers refuse a change of either on a row, an insert at an era that is not current, and a
      move of the current era down, by an update, a delete, an insert or a replace. A pending row
      of an earlier era stays, and a start of its key is `RecoveryOwed`. A settled row of an
      earlier era answers no more, and a start replaces it. The era in every answering read, and
      the era and the flag held by the read. The as-built text says that no clock watermark is
      kept, because a change is a desired-state edit. Tests of the era, of the triggers, of a
      damaged era and flag, and of migration 10 to 11 with its rows kept.
- [x] The record change of ADR-095, task 2c1b: `state`: the quotas by time inside the start, with
      `OverQuota` of the latest release and nothing written, the indexes of the counts in
      migration 11, and a read-only check of the quotas that config runs before `made_journal`.
      The window in SQL equal to `answers_at`, rows of an earlier era not counted, and a flag
      that is not 0 counted against the shared quotas. Tests at each limit, of the window and the
      era for each quota, of the query plans, and of two stores.
- [x] The record change of ADR-095, task 2c2: `state`: the prune of the window, in batches of
      `MAX_PRUNE_ROWS` at most, settled rows alone, each `unchanged` with its command, and the
      settled rows of an earlier era too, in two walks that seek `record_changes_window`, share
      one budget, and read 1,000 rows each at most. A pending row stays, and so does a row of
      `applied`, `failed` or `unknown` past its window whose command stayed at `received`, as the
      start keeps it for the repair, and a row of an era that is no integer of 1 or more. Tests of
      what goes and what stays, of the order, of the window at its edges, of the query plans, of
      the work of a batch and of the rows it keeps, of the cap and the one budget, of the bounds,
      of a prune beside a start and a settlement of one key, and of a start behind a prune.
- [x] The record change of ADR-095, task 2c3a: `state`: migration 12, which stops on a command of
      the prefix `records:` that is no record change, then keeps that prefix for record changes,
      the count of the audit by triggers, and an index of the places that do not read.
      `JournalBases`, what the running revision reads of each journal: its zone, the base of the
      zone and, after a cut, the cut point, which config takes under the lock. The prune of the
      audit: a command of origin `api`, past `received`, with no row in `record_changes` and no
      pinned place, older than `audit_seconds` or past `audit_rows`, the oldest first, then by id,
      in batches of `MAX_PRUNE_ROWS` at most, reading 1,000 commands and places at most, alone
      with the cascades of its zone and its places. Tests of the age, the bound and the order, of
      pinning, of cuts, a remake, a deleted zone and a restore, of the prefix and of migration 12
      on a ledger that breaks it, of the count, of the cap and the reads, of the query plans, and
      of a prune beside a settlement.
- [x] The record change of ADR-095, task 2c3b: `state`: the start holds the bounds of pinned rows
      of a zone and of the server for a journal start, with `PinnedZone` and `PinnedServer`, and
      the bound of the audit for every start, where it prunes room or answers `AuditFull`, after
      the quotas, as Decision 5 orders them, in its transaction, from the `JournalBases` that it is
      given, of the revision that its request read. The pinned commands are counted from their
      places, a place that does not read and a pending row included, up to the bound and no
      further, from the spans of the zone alone for a zone. Tests at each bound, of a cut, of the
      places of other commands, of a place that does not read, of the time of `AuditFull` and of
      the rows that give none, of the order of `OverQuota`, the pinned bounds and `AuditFull`
      together, of bases of another revision, of the query plans and the work, and of two stores
      at each pinned bound.
- [x] The record change of ADR-095, task 2c3c: `state`: the steps of the start in shared
      functions, with no change of behavior: the checks before the lock, the row of the key, and
      the bounds in their order as `RecordBound`. The tests of the start hold it.
- [x] The record change of ADR-095, task 2c3d: `state`: `admit_record_change`, what a start would
      meet with nothing written, by the code and the order of the start, as `RecordAdmission`,
      for task 6b, in place of `over_record_quota`, and `JournalSpan` exported with a checked
      constructor. Tests of each answer against the start, of a prune of the audit rolled back, of
      a held and an owed key, of bases of another revision, of a second store that waits for a
      start, of the operation that a failure names, and of spans built outside the crate, a span
      with no zone or with a cut point below its base refused.
- [x] The record change of ADR-095, task 2c3e: `state`: `record_change_commands`, the commands
      that rows name, by the column of the command alone, for the skip of task 6b. Tests of a row
      that does not read, of a command with no row, of an empty list, and of the plan.
- [x] The record change of ADR-095, task 2c4a: `state`: `check_record_change_era` and
      `advance_record_change_era`, with one rule of the era for both: one row of the era, an
      integer era below the maximum, and every row of an integer era through it, and a move that
      takes: the check runs it and rolls it back. Tests of the rows that a move closes, from era
      1, 2 and 3, through the start of each key, of an era at its maximum, of the eras that a
      ledger has not had, a single row of another id among them, of a trigger that aborts the
      move, ignores it, moves the rows with it, deletes stored answers or changes a command beside
      it, of a check that moves nothing, and of two stores.
- [x] The record change of ADR-095, task 2c4b: `tadoru`: a restore checks the era of the staged
      copy before anything is replaced, and moves the era right after the files are in place,
      before its mark clears. An archive with no `control.sqlite` keeps the ledger of the state
      root, which the restore checks before its mark and moves after the files. The lines of
      `manual/backup.md` and `manual/troubleshooting.md` that are true then, and the writer rule of
      `control.sqlite` in `05-storage-layout.md`. Tests of restored settled, pending and
      waiting keys, of an era at its maximum on either side, of an archive whose ledger aborts or
      ignores the move, and of an archive with no ledger over a ledger here with rows of era 2, and
      over a link to a ledger or to nothing. The ledgers from before migrations 11 and 12 are
      tested in `state`, and through a restore in 2c4c.
- [x] The record change of ADR-095, task 2c4c: `tadoru`: tests of several restores, each key of
      each archive checked, and of a stop at these points of a restore: among the files, before
      and after `control.sqlite`, through a stop inside `state::backup::put_in_place` that only
      the feature `test-support` of `state` builds in a build with debug assertions, and after
      the era, the sessions of an archive that carries `auth.sqlite` and a session, which is gone
      at the stop, the manager, the adoption and the reconcile. A start of the binary against a state root with a mark
      exits before it opens a database. Restores of archives whose ledger is at migrations 10 and
      11. A failure of `mark_finished` is not tested apart: it leaves the mark as the stop after
      the reconcile does. The feature is off in an ordinary build of the binary; a build with
      `--all-targets` turns it on, because it builds the tests too.
- [x] The record change of ADR-095, task 3a: `zone`: `Edit`, each line held with its text as
      sent, and the octets of Decision 4 with known answers.
- [x] The record change of ADR-095, task 3b: `zone`: the checks of one line of the request alone
      (Decision 3), and the rank that names the line of a refusal.
- [x] The record change of ADR-095, task 3c: `zone`: the checks of two lines of the request alone
      (Decision 3 and ADR-158), each refusal with the line that answers for it.
- [x] The record change of ADR-095, task 3d: `zone`: the working sets of an update and the list of
      the replay open to a record change: the record a set holds, a replacement, the lifetime of
      a set, the record a take gives, and a serial that a change of the list alone moves.
- [x] The record change of ADR-095, task 3e: `zone`: the engine of the six steps, with the off
      list, `set_ttl`, a serial that moves once, and the zone after built by the replay of its
      change.
- [x] The record change of ADR-095, task 3f: `zone`: a property test that every order of one
      request gives one change, and that the change replays to the zone after.
- [x] The record change of ADR-095, task 4a: `zone`: the planner and `Zone::edit`: "serves" as
      ADR-095 defines it, the table of each list, the lifetimes, `last-apex-ns` on the final NS
      set, and the outcome of each line. Tests: a set replaced with no lifetime keeps its
      lifetime, an add at another lifetime is `lifetime-differs`, and a new set takes the
      default.
- [x] The record change of ADR-095, task 4b: `zone`: the rules of replacement for an add and a
      turn on, the matrix of CNAME and DNAME, the cap of the change, and the table of errors
      that `config` maps. No code of `config` calls `Zone::edit` before this task.
- [x] The record change of ADR-095, task 4c: `zone`: a property test that a request again on the
      zone after it is unchanged, and the fuzz target `zone_edit`, with 60-second runs of it, of
      `zone_update` and of `replay_fold`.
- [x] The record change of ADR-095, task 5a: `config`: `Payload::RecordChange` with the four fields
      of Decision 1, `RecordSubmission` with the key id, the precondition, the audit user and the
      quota scope, and the fingerprint, the key id and the command id with known-answer tests. The
      lines keep their text in `zone::Edit`, which gives the excerpt of each line, so `config`
      holds no list of its own beside them, and a refusal of the request alone gives the excerpt
      of its line. The precondition counts its 1,024 octets on the field lines joined with `, `,
      and reads as `If-Match`: a bare `*`, or a list of entity tags, else no precondition and a
      `400` with no row. A revision, a batch, a thaw, `refuse_on`, `submit_update` and
      `submit_acme_record` refuse the payload by name, and no update policy reads it. Tests: the
      vectors of Python hashlib with two lines in each list, the full command id, a key of several
      octets per character, and `If-Match` with `*` in a list and a token that is no tag.
- [x] The record change of ADR-095, task 5b1: `config`: the bytes of the answers: a change, a stored
      problem with its line, and `key-reused`, each with its fields in one order, the title of
      each rule from one table, and the detail cut to 1,024 octets at a character boundary. The
      outcome of each line is a `RecordOutcome`, its list and whether it acted, which the row
      keeps as one octet, so a recovered answer groups the outcomes by list. The classifier of a
      repeat, which reads a stored body only where it is one JSON object. Tests: the golden bytes
      of each class with each title written out, an excerpt cut across octet 200 for the body and
      the row alike, the longest body under 16 KiB, and bodies that are not one object.
- [x] The record change of ADR-095, task 5b2a: `config`: steps 2 to 5 of Decision 5, with
      `Abandoned`, the repeat under the lock, and the stored answers through `start_record_change`
      with the quotas. A stub of either kind is a stored `kind`, and each failure of the ledger
      keeps its kind in the answer. Tests: a zone not held stored and its repeat, a stub of each
      kind, a pending row and `key-reused`, a stored answer of 1,000 lines against its golden
      bytes, a stored body that is not one object, a pending row of an earlier era, the quota of
      the caller, and a full audit and each bound of it, which store nothing. A change that passes
      step 5 answers `500` until 5b2b lands. The try of an owed result of step 1 is task 7a's.
- [x] The record change of ADR-095, task 5b2b: `config`: the gates of step 6 of Decision 5 and the
      second check of step 7, with `journal-lost` told apart by `bound`. A bare `*` reads no
      version, the listed gate reads its own zone alone, and the steps of the journal read no
      command row of the change. Tests: a zone turned off and frozen, a rename, another
      `If-Match`, a stored `version-moved` after the version comes back, an unsettled head, a
      listed zone and a lost journal, the order of the gates, the second check, `*` with no view,
      a listed zone that does not read beside the zone of the change, and a kept command under
      the id of the key. A change that passes step 7 answers `500` until 6a lands.
- [x] The record change of ADR-095, task 6a1a: `config`: `Zone::edit` under the lock with the
      scheme and the default lifetime of `zone.toml`, else of `[zones]`, and the serial clock read
      once, the mapping of every error to its stored answer with the excerpt of its line, and
      `at_files` after `bound`, changed only where it names the zone. A record change moves the
      serial by the scheme of the zone (`08-zone-defaults.md`). The row and the body take one
      `RefusedLine`, and a line that does not convert, a zone that this build does not edit and a
      default lifetime that is no lifetime are a `500` with no row. Tests: a refusal of a line and
      one of the whole request, a refused line of 16 KiB with one excerpt in the body and the row,
      `unreplayable` stored with its repeat, a zone not edited with no row, where each setting
      comes from, a planned zone with the scheme and the lifetime of each source of them, the clock
      read once, a zone that `bound` refuses kept at its files, a refusal that builds no view, and
      a clock before 1970.
- [x] The record change of ADR-095, task 6a1b: `config`: the row `unchanged` of a change in
      effect, with its outcomes, its serial and the version of the zone as its entity tag, through
      one start of the rows that write no journal, which passes the bases of the journals and
      answers each bound of the audit. Outcomes that no row keeps are a `500`. Tests: a change in
      effect and its repeat, the zone out of `at_files`, and a change in effect on a zone that is
      not at its files, which builds no view.
- [x] The record change of ADR-095, task 6a2: `config`: the room of ADR-094 and the checks across
      files of step 10, the set of an update shared by both writers. The reasons of the room say
      "this change", for every writer. Tests: a zone past one master file and a check across
      files, each stored with its repeat; a set past the room, which notes the zones with updates
      due and goes on after a checkpoint; a bound that drifted, a `503` that goes on once counted
      again; and an alias that only the replay of a held zone shows. A change that passes them
      answers `500` until 6b lands.
- [x] The record change of ADR-095, task 6b1: `config`: a start passes over each command at
      `received` that a row of a record change names, by the rows themselves
      (`record_change_commands`), and lists it. A command of the prefix `records:` with no row
      follows the generic recovery. Each zone of a listed row owes a result, and every writer of
      the zone's journal checks that right after the lock and takes no change: a client update, an
      ACME record, a record change, a checkpoint by hand and by the tick, a freeze, a thaw and a
      prune of the journal, and a checkpoint with the server stopped. The tick takes an owed zone
      from its queue alone, before it reads the running revision, and the prune reads nothing of
      an owed zone, and nothing at all where every zone owes. A refusal of it is kept under no key. A row holds its zone alone only where the ledger gives exactly
      that zone for its command and the journal of its row is of it, by the ledger or by the
      header of the file. Anything else holds every zone, and where the rows do not read, every
      command at `received` with no revision waits and holds every zone. The head of an owed zone
      is `Unsettled` at what it serves after the replay of the start and through every
      generation, and the health report names the command and the later build that settles it.
      `Append::Io` names the write or the sync that failed. `manual/troubleshooting.md` gains the
      warning of the start. Tests: a pending row with a whole frame and with none, a settled row
      whose command stayed at `received`, a command of the prefix with no row, a read of the rows
      that fails beside a client update, each writer against a pending row after a restart, keyed
      or not, a command with no zone, a wrong zone and two, a journal that only the header names,
      the tick and the prune with a head at its journal, the tick with a pointer that does not
      read, an ACME record before its row lookups, a checkpoint with the server stopped, the
      reason of the health report beside off, stopped and at its files, the head through a
      reconcile and a later generation, and the stage of each failure.
- [x] The record change of ADR-095, task 6b2: `config`: the admission of a journal row before
      `made_journal` (`admit_record_change`), with the bases that 5b2a takes, read once for the
      request under the lock: the quotas, the pinned bounds of the zone and of the server and the
      bound of the audit, each a `429` or a `503` `audit-full` that stores nothing, and a zone at
      its pinned bound noted due for a checkpoint at the place where its journal stands. The check
      before `made_journal` writes nothing, and the start stays the authority on each bound. The
      refusals of the append that can be known before the pending row, a change that acts on no
      line, a sequence past the largest that the ledger keeps and a frame that does not write, are
      a `500` that stores nothing. A `429` names the quota that is full: of the caller, the zone
      or the server. `submit_record_change` takes a clock: the lookup before the lock takes a
      sample of its own, and every step under the lock after the barrier takes the one sample read
      right after it. Tests: a change past a quota, each pinned bound by its time and its words, or
      the bound of the audit on a zone with no journal that leaves no journal, no row and no new
      version; a zone with a journal at its pinned bound, noted due with no head of this process;
      a row that another writer starts before the admission, pending, settled or of another
      request; a journal at the highest sequence; exactly two samples of the clock, the second
      under the lock, for a refusal and a change in effect, with a clock that steps back and a
      quota window that ends during the wait; and an owed zone, before the second sample.
- [x] The record change of ADR-095, task 6b3a: `config`: the append of a change of records at
      its intended place (`append_change_at`), which refuses another place before it writes; the
      stage of a failed append as a type (`AppendStage`, carried by `JournalFileError::Append` and
      `Append::Io`), for a write that leaves the frame whole, short or absent and for a sync; and
      the title of the stored `500` `append-refused`, "The journal took no change". Tests: an
      intended place that does not match, which writes nothing; the stage of a write and of a sync;
      and the title in its table.
- [x] The record change of ADR-095, task 6b3b1: `config`: the journal as it stood before an
      append (`Before`) and the change as the zone serves it (`Served`), with private fields: only
      an open journal makes the first, and only the publish after an append (`serve_append`, which
      the update path now shares) makes the second. Tests: the update path, as before.
- [x] The record change of ADR-095, task 6b3b2: `config`: the owed results of this process, in
      `record_submit/settle.rs`, dormant until 6b4a. An owed result (`OwedResult`, with private
      fields) is made from a `Before` or a `Served`, and its head follows from what it keeps: an
      append that did not settle, `Unsettled` at the journal before it; a settlement `applied`
      that the ledger did not take, at the change where the highest sequence of the journal took
      its place as the witness, as Decision 5, step 17 says, and `Unsettled` at the change where the
      witness failed too; a settlement of a refused append, with the head before it; and a change
      served with no version known, `Unsettled` at the change. A zone holds one owed result at
      most: a second is logged, and the first stays with its head. Tests: the owed append, the
      landed change of a change appended and published for real, the reason of the barrier word
      for word, and a second entry.
- [x] The record change of ADR-095, task 6b3c: `config`: the stop of a zone in this process
      (`stop_zone`), dormant until 6b4a: it publishes the zone stopped through the hook of the
      query path, so it answers SERVFAIL while the other zones go on, and the health report gives
      its reason. Tests: a stop with two zones, through the hook, and an update of each.
- [x] The record change of ADR-095, task 6b3d1: `config`: one settlement helper (`settle`),
      dormant until 6b4a. A row settled now or before is done; any other error settles once more,
      which the store compares as it compares the first, so an error after the commit answers the
      stored row; and a second error owes the result, with the witness of `applied` alone. The
      stored answer of a refused append has a fixed detail, and the reason goes into the problem
      of the command. Tests: a settlement now and again, for `applied` and for a refused append;
      an error after the commit and a first settlement that does not reach the ledger; a
      settlement that does not land, witnessed, unwitnessed and refused; and a refused append whose
      reason names a file.
- [x] The record change of ADR-095, task 6b3d2: `config`: a settlement that disagrees. An
      `applied` names the change as the zone serves it, which must be the change of its row: at
      the place after the journal before it, under its revision, at the head that the zone serves
      now, and at the place and the revision that the pending row names. A row settled otherwise, a
      key with no row of the command and a place that another command holds stop the zone too,
      with the head `Unsettled` at the place of its journal, and answer `500` `internal`. The
      reason of a stop names the result and the status that the ledger holds, and no command of
      tadoru: until 8a, the next start reads the zone again. Tests: a row settled otherwise, a key
      with no row of the command and a place held, at the first settlement and at the second, with
      a row of the same body and another problem, each with its reason word for word; an `applied`
      of another place, another revision, another digest or no publish; and a row that names
      another place or another revision.
- [x] The record change of ADR-095, task 6b4a: `config`: the change that lands
      (`ConfigManager::land`): `made_journal`, the pending row at the next place of the journal,
      with the bases that the admission read, the append at that place, the publish, the head and
      the notes (`serve_append`, as for an update), the version from a view of the new head that
      is built and not stored (the view is stored as the lock goes), and the settlement `applied`.
      Each result that does not settle: a write or a sync that failed owes the result; a refusal
      that no check foresaw settles `failed` with the stored `500` `append-refused`, or owes it
      where the ledger does not take it; a settlement that the ledger does not take owes it; and a
      version that is not known owes the result with nothing settled. Tests: a change that lands on
      a zone with no journal, with its answer, its serial, its witness, its repeat and a start that
      serves it with the same version; the tests that met the end of 6b2, now landed; a write and a
      sync that fail; a refusal after the row, settled and owed, with its problem and a restart; a
      settlement that does not land; a version that is not known; a reader between the version and
      the settlement, who sees the version before; and the barrier against a client update and
      another change after each owed result.
- [x] The record change of ADR-095, task 6b4b: `config`: the serial of each scheme on a change
      that lands, and the quiet note of the checkpoints for a zone with no update policy (Decision
      1, point 5). Tests: a change that lands and a start under `increment`, `unixtime` and `date`,
      with the answer, the SOA served, the frame, the repeat and the version; and the quiet note
      of a zone with no policy and none for a zone with one.
- [x] The record change of ADR-095, task 6b4c: `config`: a pending row of another writer. A
      pending row under the key of a request, of the same request or of another, which another
      writer started, found at the repeat lookup, at the admission or at the start, holds the zone
      of that row as owing its result (`Owed::Started`) before the answer. The zone is the one that
      the ledger gives for the command of the row, where its journal is of it, and else every zone.
      A start that refuses after `made_journal`, which only a writer outside the lock of the
      applier can cause, leaves that journal empty: a valid state that serves nothing new, which
      fails safe, as the main agent decided. `manual/troubleshooting.md` gains the results that a
      running server owes, a version that stays where the witness landed, a frame that the last run
      did not publish, and the stop of a zone whose row and journal disagree. Tests: a pending row
      of the same request before the admission and before the start; a pending row of another
      request at the repeat lookup, the admission and the start; each with every writer of the zone
      at the barrier and another zone going on; and a quota that another writer fills before the
      start.
- [x] The record change of ADR-095, task 6b5: `config`: each crash point that the matrix of the
      design names, after a restart, and the as-built text of 6b. Tests: an empty journal with no
      row, a pending row with no frame, a torn frame, a whole frame, a whole frame with its highest
      witness, and an `applied` row with no frame, which the lost reading stops.
- [x] The record change of ADR-095, task 7a1a: `config`: the try of a settlement that this process
      owes (`try_owed`, in `record_submit/settle/owed.rs`), dormant until 7a3. Its answer (`Tried`)
      says whether the writer goes on: nothing owed, or the result settled now; or not: still owed,
      or a result that the try does not decide. A settlement `applied` or of a refused append is
      written again at the time that the writer's clock gives once, only where a settlement is
      tried. Where the ledger takes it, the head goes back to the change of an `applied`, or to the
      journal before a refused append, only where it is still the head that the failure left, or the
      `Unsettled` that a hold made of it, under the revision of the result, and the entry goes last.
      A ledger that does not answer twice leaves the result owed, and so, until 7a1b, does a ledger
      that holds something else or no row of the key. A row that a start left, a command that the
      start could not tell, the hold of every zone, an append that did not settle and a change with
      no version known are held with no call of the ledger and no read of the clock. An entry of
      every zone comes before the zone's own result, at the try and at the barrier. Tests: each kind
      settled at a try, at the one time that the clock gave; a head that moved and another revision,
      which keep the head; the head of a refusal that a hold left; a ledger that fails, with the
      head kept; a try past the window; each held kind, and the zone's own result under the hold of
      every zone, with no call of the ledger and no read of the clock; and a crash after the ledger
      and after the head.
- [x] The record change of ADR-095, task 7a1b: `config`: a ledger that holds something else at a
      try. Where it settled the row otherwise, or another command holds the place of the change, the
      zone stops first, then the entry goes. A key with no row is a settlement that the audit took
      (ADR-161) where the command is gone too, or ended as the result owes it: `activated` with the
      place of the change as its one place, or `failed` with the problem of the refusal, cut as the
      ledger keeps it. Anything else disagrees. A read that fails is read again, and a second
      failure leaves the result owed. A result that stays owed warns once for its entry. Tests: a
      row settled otherwise and a place held, which stop the zone; the audit that took the row, with
      the command gone, ended as owed, with a problem past the bound of the ledger, ended with
      another problem or with only a start of the problem, still waiting, waiting at its place, at
      another place, at no place and at one place more, and a read of the places that fails once and
      twice; the cut of a problem, of each width of character and around the bound, as the ledger
      keeps it; one warning across tries that fail, counted where it is logged; and a crash after
      the stop.
- [x] The record change of ADR-095, task 6b4d: `config`: a row of the key that does not read under
      the lock, such as a pending row whose command has no zone in the ledger or two, holds every
      zone (`Owed::Unread`, which names the row and no command), because nothing says which journal
      that row can change; the answer stays `500` `ledger-unread`. The lookup before the lock no
      longer answers such a row, so the lookup under the lock meets it. The main agent chose this
      fail-safe hold. The admission and the start of a row, with a journal or with none, meet such a
      row the same way. Tests: the row with no zone and with two zones at the lookup, and a row that
      turns unreadable after the lookup, at the admission, at the start of a row that writes no
      journal and at the start of a pending row; each with the answer, the entry of every zone,
      every head `Unsettled` with no version of the records, the barrier of either zone with no
      command, and a client update to either zone refused; and a try that holds the hold of every
      zone with no command.
- [x] The record change of ADR-095, task 7a2a: `config`: an owed result bound to the journal of its
      zone. A try puts the head back only under the revision of the row, as ADR-095 Decision 6 says,
      so after a generation that replays the zone it writes the ledger alone, the head stays
      `Unsettled`, and a start reads the zone again. The plan moved the restore to the head of each
      generation; review found that against Decision 6, and the main agent kept the ADR as written.
      The journal of the result (`OwedResult::restore`, from its kind) is the lineage of the zone
      under ADR-079. A zone with no head of that journal settles the ledger alone: no head goes
      back, no zone stops, a disagreement is logged, and the entry goes, so it holds no zone made
      again. Each generation names the zones that it serves at their files
      (`GenerationReplay::at_files`): the reading replayed no journal of them, and this process
      holds none of them stopped. An owing zone among them, as after a rollback that lists it
      unmarked or a delete and a create of its files in one generation, loses its head
      (`detach_owed_at_files`), so no `Unsettled` head is left behind. A zone held stopped keeps its
      head, and so does an append that did not settle, for 7b. A zone made again over the journal
      that a generation kept is of the same lineage, but the generation lists it unmarked at its
      files, so the try puts no head back. Tests: a head that moved, which stays; a generation and
      then a try, for each kind, with the head left `Unsettled`; a head of another journal, left as
      it is, with a disagreement that stops no zone; a rollback and a delete and a create in one
      generation, for each kind, with the head dropped and the ledger settled alone; a zone held
      stopped through a generation, for each kind, which keeps its head and its entry; a zone
      deleted, made again over the kept journal and made again with another journal, each held until
      the try; and a disagreement of a deleted zone.
- [x] The record change of ADR-095, task 7a2b1: `config`: the version of a change served with no
      version known (`Landed`), from the files of the revision of its row (ADR-095 Decision 6), at
      the head that the try puts back, through the view of the zones as they stand
      (`ZoneView::records_version_at`), which sets no head and stores no view. The version of a head
      is one function (`version_head`), for the view and for the try. Where the revision that runs
      is another, or the zone is stopped, the version is not known: the result stays owed with no
      call of the ledger, no read of the clock, and a warning of its own (`Owing::Unversioned`); the
      words of each warning come from one function. A version that is known holds the result until
      7a2b2. Tests: the version at a head equal to the version of the view once the head is set; a
      zone stopped, a restore of another revision, a generation, and a zone held stopped through a
      generation, each owed with no call of the ledger, no read of the clock and its own warning;
      and the words of each warning, whole.
- [x] The record change of ADR-095, task 7a2b2: `config`: the settlement of a change with no version
      known. The row of the key is read with no window (`ControlStore::record_change_of`, L-A3) and
      bound: a pending row, or a row settled `applied`, of the place and the revision of the change
      goes on, and anything else disagrees. The clock is read once, after that, and the settlement
      `applied` is built from the outcomes of the row that the ledger passes, so a row settled
      before is done only where it holds the same version and body. A change with no version of a
      zone whose head of the journal is gone settles `applied` with no version. The try is dormant
      until 7a3, so `manual/troubleshooting.md` says so with 7a4. Tests: the version never seen
      before the settlement, in the view built and the view published, then held by the row with its
      body byte for byte and its outcomes as they were, at the one time of the clock, and given by
      the view; a ledger that fails, with no version seen; the body of a row whose outcomes changed
      after the first read; and a first call that fails after the clock, with one time read across
      the retry.
- [x] The record change of ADR-095, task 7a2c: `config`: the tests of the row of a change with no
      version known, and of the prunes. A row settled `applied` before with the same version and
      body is done, and the head goes back. A pending row of another place or another revision, a
      row settled `applied` at another place, or with another version or another body, a row settled
      another way, and a row gone while its command waits, stop the zone, with the clock read only
      where the ledger compares a settlement. A change with no version of a zone deleted, or at its
      files after a rollback, settles `applied` with no version, byte for byte. A try after the
      prune of the window in the rounds of the prunes (task 9) settles, with the audit keeping the
      command at its pinned place.
- [x] The record change of ADR-095, task 7a3a: `config`: the try in the writers of a journal through
      the API and the query path, right after the lock and before any read, in place of the refusal
      of 6b1. `tried_barrier` answers what the writer does (`Barrier`): it goes on where the zone
      owes nothing or the try settled it; it refuses as the barrier did where the zone still owes;
      and where the try stopped the zone, it answers as it answers for a stopped zone. A client
      update and an ACME record try before `wanted`, at the wall clock of the checkpoints
      (`wall_now`), and a change of records tries at step 1, at the clock of its request. A settled
      repeat of a key answers before the lock and needs no try (ADR-095, "Before the lock"). Tests:
      each of the three writers with a result that settles at its clock and with the lock held, and
      then does its work; one that stays owed; one whose try stops the zone; a second change that
      waits with `503` `unsettled`; and a client update whose `wanted` runs after the try.
- [x] The record change of ADR-095, task 7a3b: `config`: the try in a checkpoint by hand, a freeze
      at both of its locks, a thaw, and the prune of a journal, right after each lock and before any
      read. The checkpoint, the freeze and the thaw (`tried_refusal`) go on to their own answer for
      a stopped zone where the try stopped it. The prune tries every owed zone from the map before
      the list of the zones, holds a zone that its try stopped with no read of it, and tries the
      chosen zone again at its final lock. The checkpoint with the server stopped keeps its refusal.
      `manual/troubleshooting.md` says that the next writer of the journal settles a result that the
      ledger did not take, so a ledger that failed for a moment needs nothing. Tests: each of these
      writers with a result that settles at the wall clock with the lock held, and then does its
      work, one that stays owed, and one whose try stops the zone; a result owed between the two
      locks of a freeze, and one owed during the copy of a prune, each settled in the ledger; a
      prune at its first lock; a prune whose try stops the zone, with no read of its journal; no
      settlement at the checkpoint with the server stopped; and a stop at the try, answered exactly
      as a stop, with the keyed checkpoint, freeze and thaw keeping their refusal under the key.
- [ ] The record change of ADR-095, task 7a3c: `config`: what the tick keeps of a zone that owes.
      Since 7a4a the tick takes the lock and tries every owed result first, so the try itself is
      done. Two gaps are left. A due zone whose try leaves the result owed becomes a failed
      checkpoint, and it waits for the hour of a retry after the result settles. A note of the room
      of the set on such a zone is lost, and a failed checkpoint keeps no reason, so a zone due for
      room comes back as due for its limit. (Parked on 2026-10-23, while the maintainer was away.
      Three rebuilds of a fair queue of owed zones each had Majors in review. A rebuild first makes a
      small type of its own for the queue and its states, with tests of the order and of the merge
      of the reasons, and then the tick uses it. Branch `lanec-7a3n` holds the last rebuild.)
- [x] The record change of ADR-095, task 7a4a: `config`: the try in every generation, with the
      lock in one step. `hold_applying_tried` takes the lock and tries every owed result at the
      wall clock of the checkpoints, and each generation under it takes a `Tried` of its own, which
      names its manager and which `apply_locked` takes up, so each command of one pass of
      `apply_all` tries again. These take it: `submit`, `submit_on`, `submit_if_changed`,
      `apply_all` before its decision, the checkpoint by hand, the freeze at its second lock, the
      thaw, and the tick of the checkpoints, which tries before any read and then refuses a due
      zone that still owes. The checkpoint with the server stopped takes
      `hold_applying_tried_for`, which refuses its zone where it owes before the try.
      `Applying::with_server_stopped` is gone. A generation whose try leaves a result owed goes on,
      and holds the zone. The as-built text of 7a, and `manual/troubleshooting.md`: a change of the
      configuration and each tick try too, and a change with no version known of a zone that a
      change of the configuration deleted, made again or serves at its files settles with no
      version and no ETag at the next try. Tests: each of `submit`, `submit_on`,
      `submit_if_changed` and `apply_all` settles what a zone owes at the wall clock; a note and a
      rollback while a zone still owes; and `apply_all` whose decision comes after the try.
- [x] The record change of ADR-095, task 7a4b: `config`: the checkpoint with the server stopped
      checks again that no server runs right after the lock, before it tries anything, and the
      tick reads nothing of a due zone that its try stopped and records no failure of a checkpoint
      for it. The check that a `Tried` names its manager holds in every build. Tests: a pass of
      `apply_all` whose second command tries again and settles; a try of one manager that runs no
      generation of another, in every build; a writer that publishes while the checkpoint with the
      server stopped waits for the lock, held by a barrier, after which the ledger, the stopped
      zones and the generations are as they were; the tick, whose try right after its lock
      settles the result of another due zone, which is not refused, while the zone due longest
      takes its checkpoint; the tick whose try stops a due zone; and a crash right after the
      ledger of the try of a generation, before it stages anything, and the start after it.
- [ ] The record change of ADR-095, task 7b: `config`: the decision in this process of an append
      that did not settle, with `Append::Io` naming the write or the sync, and its rules of sync.
      Tests: each outcome with no restart, and a sync that failed reads `unknown`.
      (Parked on 2026-10-23 at the maintainer's call. A try that answers `unknown` needs the next
      start to stop the zone where the change is on disk after all. The review found that the row
      of the record change is the wrong place for that fact. A client that reuses its key after 24
      hours deletes the row. The rows of a deleted zone never go, and they can fill the bound of
      the audit. The way back is a small table of its own for each change that did not land, kept
      until its journal no longer holds it. Until then, an append that did not settle holds its
      zone until 8a and 8b let a start recover it. The plan, the code and the reviews are on the
      branches `lanec-7b` and `lanec-7b-r1fix`.)
- [x] The record change of ADR-095, task 8a1a: `state`: the rows that a start checks, in one
      read. `placed_record_changes` gives each row of `record_changes` whose result can name a
      place, and each row that holds a place whatever its result, by one statement in the order of
      the zone, the journal and the sequence. Each row is decoded whole, by the decoder of the read
      of one row, with whether its command is at `received`, its one zone and the command that holds
      its place. Tests: each result, and the order.
- [x] The record change of ADR-095, task 8a1b: `state`: a row that does not read is an error of its
      own in its place in the list: a key id that is not 16 octets, a column past its bound, an era
      or a flag that a row does not keep, a rule of migration 10 that it breaks, any column that
      does not decode, and a result that names no place with a place. An era that does not read
      fails the list. `holder_of` gives the command of one place. Tests: each row that does not
      read, a damage of each column, and the plan of the query, which scans `record_changes` alone
      and finds every other row by an index with equal values.
- [x] The record change of ADR-095, task 8a2a: `config`: `Chain::behind` says how the current
      journal of a chain stands to an intended place, by each link back to it: current, through
      cuts that keep it, dropped, or not linked. Tests of each case, with a cycle.
- [x] The record change of ADR-095, task 8a2b: `config`: the reading of a zone with rows
      (`record_recovery/reading.rs`): the chain under the running revision, and the whole frames of
      the current file by sequence and by command, with its end. A zone with no chain keeps its
      file, and a file that does not read keeps its base. Tests of the reading.
- [x] The record change of ADR-095, task 8a2c: `config`: the decision of a pending row against
      the reading of its zone, by ADR-095 Decision 6 as ADR-170 amends it, with no write
      (`record_recovery/decide.rs`). The table of the answers gains `500` `not-in-journal` and
      `500` `unknown`. Tests of each case, and of a chain of two cuts whose first is below the
      place.
- [x] The record change of ADR-095, task 8a2d: `config`: tests of the decision of a pending row:
      each stop of ADR-170 points 2 and 5, with a place that the ledger gives to the command in the
      intended journal and in the journal of a cut, and the bytes of the two answers.
- [x] The record change of ADR-095, task 8a3: `config`: the check of a settled row against the
      reading of its zone, with no write (`record_recovery/check.rs`). An `applied` row agrees
      with its frame at its place alone, where the chain reads the place past the base, and with
      no frame of it otherwise; a `failed` or `unknown` row agrees with no frame of it, also in the
      file of a zone with no chain. A file that does not read says nothing, and a chain that does
      not read stops the zone. Tests of each case.
- [x] The record change of ADR-095, task 8a4a: `config`: the order of `recover`. The commands with
      a revision come first. Then, once, the thaws that the running generation commits go into
      the journals, and the `updates.jnl.new` of each zone of a row with a place that the running
      generation holds is finished (`record_recovery/start.rs`). Tests: a recorded `.new` of a
      zone with a settled row and no command that waits, beside a zone with no row, which keeps
      it for its next writer.
- [x] The record change of ADR-095, task 8a4b: `config`: the stops of a start
      (`record_recovery/stops.rs`). `stop_at_start` stops one zone and `stop_every_zone_at_start`
      every zone of an operator, until the process ends. Every generation of the process keeps
      the stops (`keep_stops`), for a zone deleted and made again under its name too, and the
      replay of the start adds them to what it publishes. Where the replay stops a zone too, the
      reason names the reason of the start first, and then its own. Tests: a stop kept by a
      generation before the replay and by the replay, a zone made again, a zone that both stop,
      and a stop of every zone with a zone added after.
- [x] The record change of ADR-095, task 8a4c: `config`: the start reads the journal of each zone
      with rows once, synced first, by its rules (`read_zone`): the base, the marks and the floor
      (`unheld_by_file`), and the lost rule of the replay (R8AA-001). Tests: a zone that serves its
      journal, a zone that a rollback lists, a missing file, and a file that lost a frame that the
      ledger knows.
- [x] The record change of ADR-095, task 8a4d: `config`: every settled row with a place is checked
      against the journal of its zone (`record_recovery/rows.rs`), and a row that disagrees stops
      its zone. Whether a journal is of its zone is read once per journal, and a ledger that cannot
      say stops that zone. A zone whose new journal does not finish stops where it has a settled
      row. Each command of a row holds its zone until a later build decides it.
      `manual/troubleshooting.md`. Tests: a `failed` and an `unknown` row at their frame, a
      `failed` row whose frame waits in a journal that the running revision does not read, a
      generation between the recovery and the replay, a finish that fails, and a ledger that
      cannot say whose journal a row names.
- [x] The record change of ADR-095, task 8a4e: `config`: after every row is checked, a command that
      stayed at `received` is moved on where its row agrees and its zone does not stop. Where the
      ledger cannot say which commands rows name, nothing is moved on. A row that waits says what
      decides it (`Owed::Started` with `Until`): the next start once its cause is gone, or a later
      build. Tests: a repair after a check that agrees, none where the journal does not read, none
      in a zone that another row stops, and none where the ledger cannot name the commands.
- [x] The record change of ADR-095, task 8a4f: `config`: a ledger whose rows do not list, a row
      that does not read, a row whose zone is no zone id, and a settled row whose journal is not of
      its zone stop every zone (ADR-170 point 6), and no command is moved on.
      `Recovered::stopped_every` and the log of the start name it. `manual/troubleshooting.md`,
      with the cases and the check of the file. Tests: each case, with SERVFAIL for every zone and
      a zone added after, and no repair while every zone stops.
- [x] The record change of ADR-095, task 8a4g: `config`: a benchmark of the start with 20,000 and
      50,000 settled rows, in one zone and in four, in `docs/99-reference/benchmarks.md`
      (`the_start_checks_a_full_window`).
- [x] The record change of ADR-095, task 8a5a: `config`: `recover` decides each pending row of a
      zone that no check stops (`record_recovery/pending.rs`). It stores `failed` with
      `not-in-journal` where no frame of the change is at its place, and `unknown` after a cut below
      its place or a remake. It keeps the row pending for a later build where the running revision
      does not read its journal (ADR-170 point 1), and until the next start where the journal does
      not say. It keeps a candidate and a torn frame for 8b, and it stops the zone by ADR-170
      points 2 and 5. Where the ledger cannot say which commands rows name, nothing is decided.
      `manual/troubleshooting.md` and `manual/backup.md`. Tests at each crash point, another frame
      at the place, its frame, and a revision that lists the zone.
- [x] The record change of ADR-095, task 8a5b: `config`: tests of the decisions of a start: a cut
      that keeps the frame and one that drops it, a remake, another holder of the place, a frame
      lost after a cut or after its witness, a base past the place before the marks, a file below
      its recorded base, a zone that a check stops, and a ledger that cannot name the commands.
- [x] The record change of ADR-095, task 8a5c: `config`: a settlement of a start tries twice
      (`record_recovery/settle.rs`). A row gone, a row settled otherwise and a place that another
      command holds stop the zone, and two failures keep the row pending until the next start.
      Tests: a row gone before its settlement, and a settlement that fails twice.
- [x] The record change of ADR-095, task 8a5d: `config`: two pending rows in one zone stop it, and
      both stay pending, with a reason that names both commands, unless each settles `unknown`
      (ADR-170 point 5). `manual/troubleshooting.md`. Tests: two rows with no frame, and two rows
      where one has its frame.
- [x] The record change of ADR-095, task 8a5e: `config`: a command of the prefix `records:` with no
      row stops every zone whose journal holds its frame in the generic recovery, which no longer
      activates it, whatever zone the ledger gives it. `manual/troubleshooting.md`. Tests: such a
      command with a frame, with a frame and another zone in the ledger, and with none, a pending
      row after a thaw that the start appends first, the waiters of the prune, and the text of
      `manual/backup.md`.
- [x] The record change of ADR-095, task 8a6: `config`: `tadoru zone journal cut` and `tadoru zone
      journal remake` take a zone that the recovery of the start stops for a change of records
      (`record_recovery/way_out.rs`, ADR-170 point 7). `manual/troubleshooting.md`. Tests: each
      stop of the recovery, with a cut below the place and with a remake, and the next start that
      serves the zone, and a zone that the start serves, which both refuse.
- [x] The record change of ADR-095, task 8b1a: `config`: a candidate and a torn frame of 8a wait
      for the replay of the start as `Owed::Recovering`, which the barrier names. After the replay,
      `replay_and_publish` settles each torn row `failed` with `not-in-journal`, where the replay
      cut and synced its short frame right after the transaction before its place
      (`Replayed::torn`). It gives the zone its replayed head back where the replay serves it, and
      then the entry goes. A row that does not settle waits for the next start. The zones that the
      settlement stops join the stops of the replay. `manual/troubleshooting.md`. Tests: a torn
      frame cut and settled, one whose cut fails, which the next start settles, the torn match, and
      a torn row of a zone that the start stops.
- [x] The record change of ADR-095, task 8b1b: `config`: the rule of the head of a version is one
      function of `view.rs` (`head_in`, `version_with`), which the view reads, and the file of a
      reading keeps its header. No change of behavior. Tests: those of the view.
- [x] The record change of ADR-095, task 8b1c: `config`: the version of a change that a start
      settles after its replay comes from the function of Decision 7, with the files of the
      revision of its row and the history of its own journal up to its place
      (`record_recovery/version.rs`). A cut at the place keeps the version, from the replacement
      that the ledger gives. Only a record that is not there or does not decode gives no version,
      and a store error is an error. Tests: the version of a landing, with and without a cut at
      its place.
- [x] The record change of ADR-095, task 8b1d: `config`: after the replay of the start, each
      candidate whose zone the replay published at its journal settles `applied` with that version.
      The zone then takes changes again, where no entry holds every zone, and a command that the
      start held beside the row keeps it held. Each check reads the revision that the replay
      published, and its record. `manual/troubleshooting.md`. Tests: each crash point whose frame
      is whole, and a cut at its frame, with the version that the view names and its ETag.
- [x] The record change of ADR-095, task 8b1e: `config`: tests of the settlement after the replay:
      the proof of a candidate, with a remake that reaches the place again; a zone that the start
      stops; a generation between the recovery and the replay that lists the zone; the head of a
      held zone read after the replay sets the heads; a candidate while every zone is held; a
      settlement that stops its zone; a repair that fails beside a candidate; and a record of the
      revision that does not read, or whose read fails.
- [x] The record change of ADR-095, task 8b2: `config`: the recovered answer is the live answer
      byte for byte (`record_recovery/tests/twin.rs`). Two copies of one root start one change under
      one command id (`state::control::testing::draw_record_ids`). In one it lands, and in the
      other its landing crashes after its frame. The start after the crash stores the version,
      status, body and ETag of the landing, with and without a cut at the place, where the journal
      before is the first, a cut, a journal whose prune raised its base, or a remake. A second start
      keeps it.
- [x] The record change of ADR-095, task 9a1a: `config`: the rounds of the prunes of a tick,
      `ConfigManager::prune_rounds`, by plan 2 of task 9. One budget of 10 batches and 50 ms for
      every arm, in the order window, audit, ledger, turned from tick to tick so each arm leads in
      its turn. The budget is taken and the queue of updates read before every batch. An arm is
      out after a short or a failed batch, and the audit after one batch. An arm takes part only
      where its batch is built, so the ledger stays out until L2 of `10-dynamic-updates-later.md`.
      An arm puts its batch in a slot before its lock goes. `Rounds` gives the ordered events and
      why the rounds ended. Tests with arms of a test: the order, the turn, the budget, short and
      failed batches, the queue read before each batch, slow batches over three ticks, many ticks
      with three backlogs, and the start.
- [x] The record change of ADR-095, task 9a1b (needs 9a1a): `config`: a batch that panics ends the
      rounds. A panic before the store answers becomes the event of its batch,
      `PruneFailure::Panicked`, and a panic after the commit keeps the count of the batch. Either
      way the events before it reach the caller. Tests of a panic before and after a commit.
- [x] The record change of ADR-095, task 9a2 (needs 9a1b): `config`: the window arm, by ADR-161:
      batches of 100, the clock read under the lock of the applier. Tests of the clock under the
      lock, of the order of a prune and a writer of the lock, of a failed batch, of a closed
      applier, and of a pruned key that is new again through `submit_record_change` with the
      clock stepped back.
- [x] The record change of ADR-095, task 9a3 (needs 9a2): `config`: the audit arm, by ADR-162: one
      batch a tick, its bases built in the same hold of the lock as its transaction, and a batch
      that deletes nothing where they do not read. Tests of the lock before and after the delete,
      of one build of the bases a tick, of a zone that a rollback lists, of a zone that an
      adoption lists after its journal is lost, of bases that do not read, and of a panic.
- [x] The record change of ADR-095, task 9b (needs 9a3): `tadoru`: the rounds at the tick, in a
      blocking task of their own after the checkpoint, with the turn of the order counted by the
      tick, and one batch of each arm at the start, right after `replay_and_publish`.
      `dns_record_changes_pruned_total{kind}` for rows pruned and
      `dns_record_changes_prune_failures_total{kind}` for failed batches, kind `window` or
      `audit`, after a commit alone, and a warning at most once an hour per kind that names the
      error and starts again after a commit, shared by the start and the timer. A tick that ran no
      batch says why at debug, and a batch that panicked logs an error. The start names its steps
      at debug of target `tadoru::start`. `manual/observability.md`. Tests of the start after the
      recovery and the replay, of the order of the steps of a real start, of 30 days of rows, of
      the counters, of the warning, and of the lines of a tick.
- [x] The record change of ADR-095, task 10a1: `zone`: the reader of one line of the record route
      (`read_line`, `read_owner`, `master/line.rs`). A line is one record on one line: its owner,
      an optional lifetime, an optional class `IN`, its type and its data, with every name
      absolute. A read against two origins finds a relative name or `@` wherever it is, the name of
      the data of NSEC and RRSIG included. An escaped byte stays in its word, and an unescaped
      comment, parenthesis or directive is refused, by one pass over the line, and so is a backslash
      at its end. An ANAME and a type that a signer makes are named apart. Tests: each form that
      reads, the escapes `\;`, `\(`, `\)`, `\@` and `\$` in an owner and in a name of the data, and
      the owner of a `set_ttl` item.
- [x] The record change of ADR-095, task 10a1b: `zone`: tests of the reader of a line: each
      refusal; the names of each held type relative and absolute; an ANAME and a type that a signer
      makes named apart, with the names of NSEC and RRSIG relative and absolute (review of task 10,
      R10A-2); a dangling backslash (R10AA-003); and a count of the steps of the check on the
      longest lines, which is linear (R10A-1).
- [x] The record change of ADR-095, task 10a2: `zone`: a line of `Zone::master_line` of each record
      of a zone of every held type, served or turned off, reads back to its record, and the fuzz
      target `edit_line` holds the reader to that on any text, and to no name that an origin
      completed, with its seeds, a long line of quoted `;` and a dangling backslash among them, in
      `ci.yml`, `nightly-fuzz.yml` and `08-fuzzing.md`.
- [x] The record change of ADR-095, task 10b: `config`: an `If-Match` that is an empty list (RFC
      9110 section 13.1.1, `#entity-tag`) holds for no version, and the row keeps it as `,`: the
      joined field lines with their blanks trimmed at both ends, which the state bounds keep. Under
      the lock it is the stored `409` `version-moved`, not a `400`, after the gates of a stopped
      zone and an unsettled head, with no read of the version. Tests: an empty field, two empty
      fields, `, ,`, a tag before an empty field, the bound on the kept form, the stored `409` whose
      row reads back `,`, and a view whose states do not read, where a tag answers `503` and the
      empty list the stored `409` that a repeat gets again.
- [x] The record change of ADR-095, task 10c: `config`: the answers that the route takes.
      `record_repeat` gives a settled answer of the key or `Continue`, and holds nothing: a pending
      row goes on to the lock whatever its lines, as the lookup before the lock of every request
      does, by one rule.
      `store_answer` gives the answer of a `StoreError` of a start: `IdsTaken` is `503`
      `ids-taken` by name, and `Refused` is `500` `start-refused`, because the route checks the
      request first. The closed applier answers `stopping`, a quota `over-quota`, and a row that
      does not read `row-unread`. The table of titles gains `aname`. `RecoveryOwed` is `503`
      `recovery-owed` with no `Retry-After`, and its detail follows what decides the change. Where
      the next start decides it, the detail is "An earlier change with this key waits for the
      server to start again. Restart the server, then send the change again with the same key."
      Where only a later build decides it (ADR-170 point 1), the detail says that a restart of
      this build does not clear it, and names `tadoru health` and `manual/troubleshooting.md`.
      `manual/troubleshooting.md` names `row-unread` and the case of a later build. Tests: the
      lookup of a settled row, a reused key, a pending row of the same lines and of other lines, a
      row that does not read and none; each `StoreError` through `store_answer`; and both details,
      for a request of the zone of the row and of another zone.
- [x] The record change of ADR-095, task 10d: `config`: a panic inside a change of records holds
      its zone before the answer (review of the plan, T10P-001). The change runs inside
      `catch_unwind`. After a panic it takes the lock again, reads the row of its key, and holds the
      zone of a pending row until the next start, or every zone where the row does not read, and
      then answers `500` `internal`. Tests: a panic right after the pending row, after which
      another key makes no row and appends no frame, and the next start settles the row `failed`;
      a panic right after the append, which holds the zone though the journal holds the frame, and
      whose row the next start settles `applied`; a panic before the row and one after the
      settlement, which hold nothing; and a row that does not read after the panic, which holds
      every zone.
- [x] The record change of ADR-095, task 10e1: `api`: the problem of the record route that no row
      keeps (`RecordProblem`, `zone_records.rs`), with the members of a stored problem, and the
      reading of the headers and the caller (`zone_records/request.rs`): one `Idempotency-Key` of 1
      to 255 octets, `If-Match`, the caller id and the quota scope. Each refusal is a `400` that
      quotes no key. The detail of a problem is cut at a character boundary at 1,024 octets at
      most (review of task 10, R10BA-006). Tests: each refusal of the key and of `If-Match`, the
      empty list, the scope of an admin, an operator and the socket, the members of a problem and
      its `Retry-After`, and the cut of a long detail.
- [x] The record change of ADR-095, task 10e2: `api`: the reading of the body alone: the JSON body
      with each list bounded at 1,001 items as it reads, each line through `zone::read_line`, each
      `set_ttl` item, `aname` and `signer-type`, and the refusals of `zone::Edit::new`. Each refusal
      is a `400`, `413`, `415` or `422`, with its line where one caused it. Tests: a request that
      reads into its submission, and each body of another form.
- [x] The record change of ADR-095, task 10e3: `api`: tests of the reading of the body: a line or an
      item of another form names its list, its index and its text; the excerpt of a long line and of
      a line with a NUL; a `set_ttl` string of 100 KiB, whose detail stays at 1,024 octets at most
      (review of task 10, R10BA-006); more than 1,000 lines in one list, across lists and in a list
      of 50,000 items; `aname`, `signer-type` and the rules of `zone::Edit::new` with their line,
      after every line reads; and a property test that no body or header makes the reader panic,
      each header missing, sent twice or of octets of any kind, and that every refusal is of the
      closed set of statuses and types.
- [x] The record change of ADR-095, task 10f: `api`: the answers of a change
      (`zone_records/answer.rs`): each `RecordChangeAnswer` as its status, type, title, body, `ETag`
      and `Retry-After`, and the quota scope of a caller. `OverQuota` is `429` with `Retry-After`,
      one day where none is known. `AuditFull`, `PinnedZone` and `PinnedServer` are `503`
      `audit-full`, each with `Retry-After`, one tick of 60 seconds where none is known.
      The title of `recovery-owed` names no way out, which its detail gives.
      `manual/troubleshooting.md` gains the answers of a change of records through the API and the
      way on after each. Tests: each kind of answer, `429` with no time as a day and with a time as
      that time and at least 1, `audit-full` with no time as 60, `recovery-owed` with no
      `Retry-After`, `IdsTaken` as `503` and `Refused` as `500` through `store_answer`, the content
      type of a stored `200` and a stored `500`, and the scope of an admin, an operator and the
      socket.
- [x] The record change of ADR-095, task 10g: `api`: the handler of `POST /api/zones/{id}/records`
      (`zone_records.rs`), not yet in the router: the caller, the reading of 10e on a blocking
      thread under a bound of its own (`read_on_a_place`), a bounded repeat lookup before the
      admission of writers, a second one where every place is taken (ADR-095 Decision 5), no place
      and no start where the deadline passed before them, and `submit_record_change` on a blocking
      thread within the write timeout, wanted only until the deadline and while the client waits.
      Tests on a router of the handler alone: a change that lands with the `ETag` that
      `GET /api/zones/{id}/records` then gives, a repeat with the same octets, `key-reused`, the
      kernel's word on the socket with `uid:998` in the audit, and on a TCP door a `401`; and
      `still_wanted`, which is false once the handler ends and at the deadline.
- [x] The record change of ADR-095, task 10h: `api`: tests of the handler: a bound of eight readings
      of its own, whose ninth is `503` `too-many-changes` with the detail of the readings, and whose
      places all come back after a reading that answers, one past its deadline and one that panics
      (review of task 10, R10C-001, R10C-002); a reading that panics on its blocking thread (`500`
      `internal`, nothing lands); a settled repeat takes no place among the writers; with every
      place taken a settled key answers and a new one is `503` `too-many-changes`; a row that does
      not read, with places free (`500` `row-unread`, every zone held) and with every place taken
      (`503`, nothing held); a stale `If-Match` and an empty list each stored as `409` and kept for
      a repeat with another `If-Match`; `*`; a pending row of the key that another writer started
      (`503` `unsettled` with its command), and other lines under its key (`422` `key-reused` and
      the zone held, or `503` with every place taken); a lookup that takes the whole deadline (`503`
      `out-of-time`, no place, nothing lands); and a change held past its deadline that answers
      `still-writing`, writes no row, and lands at a retry with its key.
- [x] The record change of ADR-095, task 10i1 (needs the checkpoint route
      `/api/zones/{id}/checkpoint` on main, which the way out of `zone-listed` names): `api`: the
      route. Its row in `ROUTES` (operator, the socket, 1 MiB), the router, the schema and
      `manual/api.md`, which says, with the route, that a large correction of the clock can end the
      window of a key early, and that a repeat after it is guarded only by a concrete `If-Match`
      (ADR-161, moved here from 9b). `manual/zones.md` (the route beside RFC 2136 updates),
      `manual/backup.md` (what a retry of a key of an archive answers, by its status),
      `manual/accounts.md`, the socket list of `09-http-api.md`, and the RFC index. Tests through
      the guard, each with a body that never arrives: no credential is `401`; a bearer viewer and a
      viewer on the socket are `403`; a credential on the socket that does not read, or is dead, is
      `401`; a session without its forgery token is `403`; each before any byte of the body, with
      nothing written and the version as it was; and the kernel's word on the socket through the
      guard.
- [x] The record change of ADR-095, task 10i2: `api`: the reference of the route (review of task
      10, R10B-2, R10B-3, R10B-7). The guard keeps a problem document that a handler declares, so
      `manual/api.md` names `RecordProblem` for the answers of the route and `RecordRefusal`, with
      `first`, for its `422`. `first` is one of an object and the string `pending`, which the page
      shows as `object or string` (R10C-003). Each call of the page sends the headers that its route
      requires, and the call of this route sends its key and a body. Tests: the schema of each
      answer of the route and of `first`, the members of a real `key-reused` and `400`, a `oneOf` on
      the page, and the headers of each call.
- [x] The record change of ADR-095, task 10j: `api`: tests of the route through the guard: a body
      past 1 MiB, declared or sent, is `413` before the handler and writes nothing, and the text of
      the key is in no answer, no header and no line of the log of a change that lands, repeats, is
      refused, is `key-reused`, does not read, or meets a row that does not read.
- [x] The configuration routes read an `If-Match` that is an empty list as the record route reads
      it (RFC 9110 section 13.1.1, ADR-099 point 4). Not part of task 10 (review of the plan of
      task 10, T10P-010). This needs no new ADR. Point 4 already reads `If-Match` as RFC 9110
      writes it, so the `400` was a gap of the reader. As built, every route of the configuration
      reads `If-Match` through `entity_tag::against`. It reads empty elements alone as a list of
      no tag, which matches no revision. Examples are an empty field line, `,` and `, ,`. So each
      route answers the list as a stale tag: `409` `stale-revision` with the current revision. The
      applier decides it under its lock, and a key keeps it. Only the detail differs, because it
      names what was sent. A `*` beside an empty element stays a `400`, as on the record route. The
      import route answers a list of no tag before it reads the tag of its view, so it parses no
      text for it. The record route keeps its own reader and its bound of 1,024 octets. Its doc
      comment, and so `manual/api.md`, no longer names a difference. Tests: the reader on each
      empty form, on a tag beside empty elements and on a `*` beside one. A property test reads
      every field of up to three bytes. On each of the nine routes of the configuration, each empty
      form gets the answer of a stale tag. A repeat gets the stored refusal, with a key and without
      one, as for a stale tag, and nothing applies. On the import route, an empty list with a
      broken text reads no text, also where the tag of the view does not read.
- [x] The reader of a zone file notes a backslash at the very end of a file that escapes nothing,
      and still reads the file as before, in an included file and on a last `;off` line too. The
      zone and a stub keep a warning that names the file and the line, `stub.zone` for a stub that
      learns its servers, and an update keeps it. `Zone::check_new_text` refuses such a text by a
      lexical pass of its own over its last line, so an earlier error hides nothing, and not by a
      count of backslashes (ADR-173 points 1 and 2). Today `bare` in `master.rs` drops that
      backslash with no word, and the reader of a line of the record route refuses it already
      (task 10a1). Tests. `manual/zones.md` and `manual/troubleshooting.md` name the warning. From
      the review of task 10, R10AA-003.
- [x] The `zone_read` target holds the reader to that mark. `Zone::check_new_text` refuses a file
      of the input only where it ends in an odd run of backslashes, at its last line. A zone that
      reads warns exactly where that check refuses a file that it reaches, and an oracle of the
      target's own finds each such end of a bare word. Without a backslash at the end of a word,
      the input reads as the same zone. The export never ends so. `zone_rewrite` checks that the
      warning comes only for a text that ends in an escape. The rules of a stub that the targets
      share count the unreachable servers apart from that warning, hold the warning to the check,
      and let a learned stub read back without it (review RBSA-001). Seven seeds of `zone_read`,
      written by hand, two of them stubs (ADR-173 point 2).
- [x] The write path refuses such a backslash in each `.zone` file that a command writes, read by
      the zone or not yet: a file change, a batch, and the files of a thaw. It refuses before
      every answer of no change and in every dry run, so the same text again is refused too
      (ADR-173 points 3 and 4). Tests of each, and of a file that no `$INCLUDE` reads.
      `manual/troubleshooting.md` names the refusal.
- [x] The write path refuses such a backslash in a file that a written file makes the zone read for
      the first time, as a new `$INCLUDE` line does. A file that the zone already reads keeps its
      warning, and blocks no edit of another file. A start, the recovery of a staged generation, a
      rollback, a restore and a first boot take such a file with the warning (ADR-173 points 3 and
      5). Tests of each, with a staged generation of an older build.
- [x] `tadoru config apply` checks such a `.zone` file before its own test of no change, and an
      import refuses it as `invalid-import`, by the command line and by the route, before its
      answer of no change. `tadoru config validate` of a zone directory refuses it in any of its
      `.zone` files. A thaw that moves a serial names it, in place of the words about `$INCLUDE`,
      and a rollback that writes a zone whole for its serial says why without naming `$INCLUDE`
      alone (ADR-173 points 4 and 5). Tests, three of them of the command line: `config apply` and
      `zone import --replace` of the text that runs, and a restore. `manual/troubleshooting.md` and
      `manual/cli.md` say each.
- [x] The check of a new text of a zone file for its escapes takes names that fit both of its cases:
      the module `escapes` of the command applier, `refuse_escapes` and `escapes_before`, and
      `uncheck_escapes` for the tests. No behavior changes (review ECP-005 of the plan of
      ADR-174).
- [x] The reader of a zone file marks a backslash right before a CRLF line end, which escapes the
      CR: on any line, in an included file and in the record of an `;off` line too. It reads the
      file as before, with the CR in the word, so `x IN TXT a\` with a CRLF line end still reads the
      string `a` and a CR. The zone and a stub warn once for each file, with the first line and the
      count (`ZoneWarning::EscapedCrlf`, `StubWarning::EscapedCrlf`), and an update keeps the
      warning (ADR-174 points 1 and 2). No text is refused for it yet, and the words do not say so.
      Tests, two lines of a stub among them. `manual/zones.md` and `manual/troubleshooting.md` name
      the warning. Found by the plan of ADR-173 (its Q8).
- [x] `Document::apply` writes the backslash of each such escape as `\013`, in place, in the text
      that it builds, so a checkpoint, a freeze that checkpoints the zone and the serial move of a
      rollback keep the comments and the layout and the bytes of the records, and the warning goes
      (ADR-174 point 5, review ECP-001). A freeze with no update past the base of its journal
      writes nothing, and the warning stays (review RECA-004). The lexical pass of every line that
      finds them is `master::crlf_escapes`. The target `zone_rewrite` holds the exact text of a
      change of nothing, with three seeds from the writer, and takes no new `Canonical` (ECP-002).
      Tests, of `apply`, of a checkpoint, of a freeze, of a rollback, and of the replay of the
      regressions on a seed. `manual/zones.md` and `manual/cli.md` say it.
- [x] `Zone::check_new_text` refuses the first line of a new text that ends in a backslash right
      before its line end, an LF or a CRLF, in the order of the lines, with `EscapedLineEnd`, and
      only then the end of ADR-173 (reviews REC-001 and RECA-002). The check of a file that an edit
      makes the zone read takes the new warning, and a thaw with `--serial-bump` checks the files of
      the operator before it moves the serial (ADR-174 points 3 and 4, reviews ECP-003 and
      ECR-007). The warnings now say that a new text is refused. The rules of a stub that the fuzz
      targets share, and the check of the target `zone_read`, take the new refusal. Tests of the
      refusal, of a file that an edit makes the zone read, of a file kept beside an edit of
      another, and of the thaw with the bump and without it. `manual/troubleshooting.md` and
      `manual/cli.md` say each.
- [x] The tests of ADR-173 run on a text with a backslash right before a CRLF line end too: a
      written file, a file that no `$INCLUDE` reads, an earlier error, a file with both line ends,
      the same text again by each shortcut, a staged generation of an older build, a rollback, a
      restore, `check_file`, the import, `config validate` and `tadoru config apply` (ADR-174 point
      4).
- [x] The target `zone_read` holds the reader to the mark of a backslash before a CRLF line end: an
      independent lexical oracle of quotes, comments and escapes names the same places as the
      lexical pass, and the same refusal as the check of a new text (review REC-002); the first
      line and the count of each warning are those of the pass (review ECP-004); `\013` in place of
      each such backslash reads as the same zone; a refusal of the reader names a line that ends in
      an odd run of backslashes before its LF (review REC-003); and the export never holds one. The
      rules of a stub compare the count of the warning (review REC-004), and `zone_rewrite` holds
      its places to the same oracle. Eleven seeds of `zone_read`, written by hand.
- [x] `ZoneView::records_version` gives no version to a zone that the snapshot stops. A zone that
      `zone.toml` turns off and the start stops for its journal is named `Off` in its state, which
      hides the stop, and gets the version of its files while the snapshot holds an empty zone in
      its place. The records and the export answer `503` for a stopped zone before they read the
      version, but the record change of ADR-095 takes the version as its gate. A test of a zone
      both off and stopped, and the property test of the version then leaves out stopped zones
      alone, not off zones.
- [x] The version of the records names the zone and the nonce of the record of the generation, so a
      version from before a restore never matches the records after it (review of the record
      change, RC1-002). Task 1 of the record change of ADR-095 replaced it. The version names the
      inputs of the zone and no nonce, because the files and the journal name the records. So a
      version from before a restore matches the records after it only where they are the same
      records.
- [x] The stub zones in `GET /api/zones` and `GET /api/zones/{id}`, with the kind `stub` and an
      optional `serial`, and one 404 that names a stub on `/records`, `/export`, the freeze, the
      thaw, `PATCH` and `DELETE`.
- [x] The stub state in `GET /api/zones/{id}`, from the stub routes that the query path has in
      force (`zone::StubsInForce`), through a read-only handle in the state of the API. The zone
      editor of the console waits for these routes (#349).
- [x] The ANAME states in `GET /api/zones/{id}`, through `tadoru_core::AnameReport`, which the
      flattening task publishes with the revision it follows.
- [x] `tadoru zone list`, `create`, `delete`, `enable` and `disable` against the running server, with
      `manual/cli.md`.
- [x] `tadoru zone records`, with `manual/cli.md`.
- [x] The record change of ADR-095, task 11a: `tadoru`: `tadoru zone change` with the record route,
      a random key for each run and the version as `If-Match` (ADR-095 Decision 11), with
      `manual/cli.md`.
- [x] The record change of ADR-095, task 11b (needs 11a): `tadoru`: tests of `tadoru zone change`
      against a fake server: the body of the options, one key and one `If-Match` for the tries of a
      run, a new key for each run, which answers go again, the wait of `Retry-After`, and the words
      after a 500 or a lost try.
- [x] The record change of ADR-095, task 11c (needs 11a): `tadoru`: the test of `tadoru zone change`
      against a running server: a change lands, a stale version gets a 409, and a second run makes
      a key of its own.
- [x] `docs/00-project/05-storage-layout.md`: the row of `stub.zone`.
- [x] `manual/zones.md`: the kinds, turning a zone or a record off, and stub zones.
      `manual/configuration.md`: the encrypted destinations of `[[forward]]`. `manual/api.md` is
      generated.
- [x] `docs/99-reference/admin-portal-gaps.md`: C2 is designed and built (needs the record change;
      the row says what is built of the zone routes since 2026-10-19).
- [x] Decide what an alias of the ordinary route into a validating `[[forward]]` with
      `rebind_protection` off answers. Today it is SERVFAIL, and the forward is never asked,
      though its own answer for the target would read Secure: the rule that refuses an alias of
      the outside into a forward that does not check rebinding reads it as the attack
      (`an_alias_into_an_unprotected_forward_is_refused_behind_a_served_zone`). A test shows it: a
      signed root and a signed `example` on the ordinary route, `alias.example. CNAME
      www.corp.test.` with its target, and a validating forward for `corp.test` with
      `rebind_protection` off, answer SERVFAIL for `alias.example` A. Found while the test of a
      shared alias into a forward of the trust epoch was written.
      Decided on 2026-10-23, while the maintainer was away, for the maintainer to confirm: the
      answer stays SERVFAIL. `an_alias_into_a_validating_forward_without_rebinding_checks_is_refused`
      pins it. The same chain answers in full and reads Secure where the forward checks rebinding,
      and also where `rebind_allow` names the question. The forward is asked for its keys, never
      for the target. A signature proves who wrote a name, not that the name is safe to follow, so
      the owner of a signed zone outside can still point an alias into the network.
      `manual/troubleshooting.md` already states the rule: an alias from a name outside the suffix
      of such a forward into it is refused. There are two ways out. `rebind_allow` names each
      question that may follow such an alias, the `question` of the log line. A `[[forward]]` of
      the outside zone to the same destination, with the check off, exempts the aliases that it
      answers.
- [x] The time a record last changed, task 0: docs: ADR-307, the section "The time a record last
      changed" of this file, the rows of `record_times.sqlite` and its `.damaged` twin in the
      storage layout, the term "point of the times" in the glossary, and these task lines.
- [x] The time a record last changed, task 1a: `state`: `record_times.sqlite` in
      `state::record_times`, in WAL mode with `synchronous=NORMAL`: its application id, its schema
      version and its `STRICT` tables with a `CHECK` on each value; the start that makes a missing
      store empty, reads a store whole and checks it (`PRAGMA quick_check`, each row, each point)
      before it gives any row, and tells a damaged store from one that does not read for a cause
      outside the file, each an error that gives no row; the write of the rows of a change and of
      the point in one transaction, the move of the points of many zones in one statement, and the
      delete of a zone. Tests: a write then a load, a write out of range, each value that the
      schema refuses, a file that does not open as a database, a store that fails `quick_check`, a
      row with a digest of 31 bytes, a lifetime past 2147483647, an off flag of 2, a time of 0, a
      point with a field that does not read, a later schema, another application id, a store that
      its permissions keep from reading (an error, its bytes kept), a property test that a run of
      writes gives the rows of the final set, and a property test that a start over damaged bytes
      never panics and gives at most the rows written, each of its range.
- [x] The time a record last changed, task 1b (needs 1a): `state`: a damaged store moves aside
      with its `-wal`, `-shm` and `-journal` as `.damaged`, `.damaged.2` and on: the file first,
      then its side files, each with a sync of the directory. A store that does not read for a
      cause outside the file stays in place. The new store is made as `.new` and renamed into
      place. Each start deletes a `.new` and moves aside a `-wal`, a `-shm` or a `-journal` that
      stands with no store. Tests: each damage of 1a moves the store aside and gives no row, a
      second damage takes `.damaged.2`, a store that its permissions keep from reading moves
      nothing, a crash after each step of the move and after the write of `.new` (by a hook that
      stops the start there), after which the next start opens no damaged file as the store, opens
      no new store beside an old `-wal` or `-journal`, keeps the old files, and gives no time; a
      `-wal` that holds rows and is left with no store, as a restore cut between its deletes leaves
      it, moved aside before the new store opens; and a `-journal` with no store moved aside.
- [x] The time a record last changed, task 2: `zone` and `config`: the digest of the identity,
      `blake3` over the tag `tadoru/record-times/1` and each part after its length; the rows that a
      frame changes, judged by the state of each identity before and after the frame, a removal and
      an add of one identity giving the state of the add; and the diff of two zones. Tests: a new lifetime and turning off or on
      move the time, a refresh alone does not, a refresh of a record with no row gives no row, a
      change of case of an owner alone does not move the time, a type of RFC 3597 by its bytes, two
      encodings that differ in where one part ends give two digests, a time of 0 or past the range
      of `Refreshed` gives no time, and a property test that the rows of a frame equal the diff of
      the zones before and after it.
      - What it built, beyond the line. `zone::RecordIdentity` (`record_times.rs`), the digest of
        the encoding above, with the lengths and the type in network order and the tag with no
        length; an ANAME line takes the type 65535 and its target in lower case (the maintainer's
        choice, from the plan pass RT-P). `Zone::record_times_change(&self, after: &Zone, frame:
        &Transaction)`, with `self` the zone before, judges
        each identity that the lists of the frame name by its lifetime and off flag in the zone
        before and in the zone that the frame gave, so the replay decides: an add of a record held
        off changes nothing, and one identity can take more than one entry (RT-P-001, RT-P-002). A
        freeze is empty; a thaw and a base are one diff with their generation
        (`RecordTimesError::NotAChange`). `Zone::record_times_difference(&self, after)`, as
        `Zone::difference` compares two versions, and `Zone::record_times_whole` for a zone that is
        new, count served records, records turned off and ANAME lines; an ANAME line takes the
        lifetime of its owner's set. `RecordIdentity::octets` gives the digest, and
        `RecordTimesChange::new` keeps its lists sorted and apart. The rows of a frame read each owner of the
        frame and the list of records turned off once (RT-P-005). `config::command::record_times::
        TimedRows::at` gives the rows their time, and deletes the rows that a time out of range
        would set. The fuzz target `replay_fold` checks at each frame that its rows are the diff,
        with a seed of a turn off and then a deletion while off. A run of frames is checked against
        the diffs of its steps at their times, not the diff of its ends (RT-P-004).
- [ ] The time a record last changed, task 3: `config`: the applier loads the store at the start,
      and under its lock, after the commit of each change and before `publish_view`, writes the rows
      and the point: a frame at its own time, a generation at `received_at` of its command, a
      rollback, a thaw or a base as one diff, and the points of the zones that a generation leaves.
      It publishes one shared map per zone in the `ZoneView`, and `Built` counts the changes of the
      times. Tests: a dynamic update, a change through the record route, an ACME add and its
      removal, a sweep of aging, a freeze, a checkpoint that changes no row, a rollback, a thaw, a
      hand edit, a deleted zone, a change of a setting after which the page still shows every time,
      and a generation whose time is its `received_at` and not its `finished_at`. The plan pass
      (RT3-P-001 to RT3-P-009) and the review (R-RT3, A-RT3) split it into these lines.
      - [x] 3a-i: the judgment of the start and the sweep. The server start opens the store after the
        replay published the zones, and keeps the rows of a zone whose point is the zone, or whose
        files every revision since the point kept (rule 0 of the repair). A zone with a stored point
        that the view gives no point, such as a stopped zone, is unrepaired; a zone with no stored
        point starts known with no rows, so a move of its serial times its SOA from its candidate.
        The command line never opens it. The point names the head that the
        records version names, so a checkpoint gives the same point before and after a restart
        (RT3-P-001). As the lock goes, the sweep moves the point of each known zone whose revision
        alone moved, in one statement, and sends unrepaired a known zone whose point moved
        otherwise; it reads nothing where the view did not change (A-RT3-002). A writer that panics
        stops the times of the process (RT3-P-003, R-RT3-002).
      - [x] 3a-ii: the frames. Each writer of a frame queues its rows under the lock right after the
        append (`serve_append`, from the zone before the frames, never from a stopped stand-in,
        R-RT3-001); a freeze and a prune of the journal queue a change that keeps every record,
        which writes an empty delta with the new point (R-RT3-003). The drain writes one
        transaction per zone; a failed write sends the zone unrepaired; a panic in the drain stops
        the times and loses the view, and the change it followed stands (A-RT3-004).
      - [x] 3a-iii: the generations. `apply_named` queues, after the flip, for each zone of an
        operator: a change that keeps every record where its version is the same before and after,
        else the diff, all rows for a zone that it makes and a stub turned primary, and the deletion
        of a zone that it drops and a primary turned stub, at the `now` that `record_attempt` wrote
        as `received_at` (RT3-P-005). A zone deleted and made again in one lock is one transaction
        of its rows (R-RT3-005). A zone stopped before or after the generation is unrepaired.
      - [x] 3b: the view. `ZoneView` holds the map of each zone whose times are known, `Built` counts
        the changes of the times, and `ZoneView::times_of` gives a map only where its point is of
        the version of the zone in the view. The rows are shared, so a change that moves a point
        alone copies none (RT3-P-007). A copy of the map of a zone of 99 990 records takes about
        0.6 ms in a release build (`view_tests.rs`, run by hand).
      - [ ] 3c: the sweep of aging through the common writer, with its test (needs A6b of
        `10-dynamic-updates-later.md`). A delete through an update stands in for its frame until
        then.
- [ ] The time a record last changed, task 4: `config`: the repair of a zone that task 3 left
      unrepaired, by rules 0 to 3. The start runs rules 1 to 3 after the rule 0 of task 3, after the
      recovery and before the first view with times; the next change of an unrepaired zone runs
      rules 0 to 3 under the lock; a checkpoint, a prune or a generation of an unrepaired zone
      tries the repair first. Tests: a crash after the append and
      before the write of its rows (rule 1, the times of the frame); a crash after the rename of
      `generations/current` and before the write (rule 2, the time of `received_at`, never the time
      of the start); a frame that the start does not settle (rule 3); a checkpoint between (rule 3); an unrepaired zone whose store works again
      at its checkpoint (the times kept); a store that still fails at the checkpoint (rule 3 at the
      next start); a failed write that removes a record, then a page that shows no time for any
      record of the zone, also after a later change brings back the version of the point; a
      generation that changes the zone and a rollback that puts the same records back, with the
      write of both lost (rule 0 fails, so no old time shows); the same with the revision between
      pruned (rule 0 fails); a change of a setting alone with the write lost (rule 0 holds, the
      times stay); a refresh in the frames of a repair for a record with no row (no time); a cut, a
      remake, a lost journal; a full disk at the repair; a zone in no revision; a change of records
      with the server stopped (rule 2 gives its diff the time of `received_at`).
- [x] The time a record last changed, task 5: `tadoru`: `tadoru restore` deletes
      `record_times.sqlite`, then its `-wal` and its `-shm`, first, under `restore-unfinished`, and
      `tadoru backup` does not copy them, with `manual/backup.md`. Tests: a restore leaves no row and
      no side file, a restore that a crash cut short deletes them at its next run.
      - What it built, beyond the line. `state::backup::remove_record_times` deletes the store,
        its `-wal`, its `-shm` and its `-journal`, in that order, through the pinned state root, passes over a name that is not there, and syncs the
        directory. The restore runs it right after its mark, at each run, before the files, with a
        stop of a test between the two (`after the mark`). The preview lists the names that stand
        first under `this deletes`, in the order of the delete (`would_remove_record_times`), so
        the cut of a long list never hides them. A name that stands as no file, such as a
        directory, refuses the restore before the mark, and the preview names it
        (`record_times_blockers`). A restore refuses an archive that names `record_times.sqlite`
        or a name that starts with it, in any case, as it refuses the names of the node, in its
        manifest or as an entry that the manifest does not list, so a crafted archive cannot put
        rows back after the delete.
- [x] The time a record last changed, task 6: `api`: `modified_at` on each `RecordLine` of
      `GET /api/zones/{id}/records`, from the `ZoneView` of the page: a time only where the records
      version of the point is the version of the zone in that view, and where the lifetime and the
      off flag of the row are those of the record. The route text says that the times are outside
      the entity tag. With `manual/api.md` regenerated and `manual/zones.md`, and `manual/backup.md`
      then says that each machine keeps its own times, from the changes that it saw, and that after
      a restore every record shows no time until it changes again (task 5 left this out, because
      no build showed a time yet). Tests: a record with a
      time, a record with none and no field in the JSON, a point of another version, a row whose
      lifetime or off flag differs from the record, the time of a record after a change through the
      route, and a version and an entity tag that the times do not move.
      - What it built, beyond the line. `KnownTimes::modified_at` (`config`) gives the time of a
        record only where its row holds the lifetime and the off flag of the record. A page
        computes the identity of its own lines alone, after the cut of the page, so a page of the
        first thousand records of a large zone hashes no other record. An ANAME line is judged at
        the lifetime of the set of its owner, as the writer stores it, so each line of an owner
        with two lifetimes shows its time at the smallest. `ZoneView::with_times_for_tests`
        publishes a map of another version or a row that drifted, for the tests of the route.
        `manual/troubleshooting.md` says that the route gives the times, and `manual/zones.md`
        says that a change with the server stopped leaves the zone with no times until task 4.
        Two reads of one version can give two times, such as after a rollback that brings back
        the same records, so the manual and the route text say that a client never keeps a time
        by the version or the entity tag (review RT6-001). A test of ANAME lines from a hand edit
        was added.
- [x] The time a record last changed, task 7 (needs 6): `tadoru`: `tadoru zone records` ends the
      line of each record with a time with the comment `; changed <time>` in UTC, and `--json`
      gives the field, with `manual/cli.md`. Tests: a line with a time, one without, and output that
      reads back as a master file.
      - What it built, beyond the line. `record_lines` (`tadoru/src/cli.rs`) appends
        ` ; changed <time>` from `modified_at`, written by `config::moment::to_datetime`. `--json`
        already passed each line of the route on whole, so the field comes with no new code, and a
        test holds it. The test of the text reads it back with `zone::Zone::read`, with a TXT
        value that holds a `;`, and finds the same records and the record turned off.
- [x] The time of aging in the API (needs 6): `api`: `refreshed_at` on each `RecordLine`, the time
      of the `;refreshed=` mark of a record that ages (ADR-156), absent on a record that does not
      age, with `manual/api.md` regenerated and `manual/zones.md`. Tests: a record that ages, one
      that does not, and a refresh that moves `refreshed_at` and leaves `modified_at`.
      - What it built, beyond the line. `Line::timed` reads `Zone::time_of` of the zone of the
        page, so the field is as old as the page and no map is checked. A record turned off has no
        time in the zone, so it has no field. No build refreshes a record yet (`[update.aging]` is
        read and not acted on), so the test of a refresh sets a later mark by a hand edit of the
        same records: `refreshed_at` moves, `modified_at` stays. `manual/zones.md` has the field.
- [x] `tadoru`: the refresh task of the learned stubs ends when its `Live` goes. `learned::watch`
      holds a strong `Arc<config::Live>`, which owns the sender of `Live::changed`, so its arm for
      a closed signal can never run, and the task lives as long as the runtime. Hold a
      `Weak<config::Live>`, as `notify::task::watch` does (review R-NT13-002 of
      `12-zone-replication/04-notify.md`). Test: drop the last `Live`, and the task ends.
      Control: a `Live` that stays. Break: hold it strongly.

Notes for Zeus:
- Tasks 3 and 4 are the high-risk ones. Task 4 now carries many tests. If it passes 400 lines,
  split it into 4a (the failed write, the view and the repair first) and 4b (rules 0 to 3).
- No fuzz target: no format of the journal or of the zone file changes, and the store reads only
  its own file. Property tests cover the digest, the rows of a frame and the diff.

## Testing

- **A zone that is off is not answered.** Its name goes to the upstream, and turning it on answers it
  again.
- **A record turned off is not served**, makes no empty non-terminal, and does not satisfy the apex NS
  rule.
- **A tool that strips the mark leaves the record off.** The `;off` line read as a comment by
  `named-checkzone` leaves the record out of BIND's zone.
- **A record turned on through the API** leaves no `;off` line after the checkpoint, and it answers
  after a restart.
- **A record turned off through the API** comes back as an `;off` line after the checkpoint.
- **A learned stub resolves.** A stub of a test zone on a local test server resolves a name below a
  further cut inside that zone, for a recursive client.
- **A client without recursion gets REFUSED** under a stub that no primary zone holds.
- **A stub at a cut keeps the referral.** A client with RD clear, and a client outside the recursion
  list, get the referral of the parent's cut.
- **An outside alias into a stub is dropped.** With a stub for `corp.example` and
  `rebind_protection = false`, an upstream answer `evil.com CNAME dc1.corp.example` is dropped by the
  rebinding check.
- **A public span does not answer under a stub.** A span from the root over `local.` leaves a question
  under the stub `corp.local` to the stub's servers.
- **Turning on the protection of a stub moves the cache generation.**
- **A stub answer and a public answer do not meet.** With a stub for `corp.example` and a public
  answer for `www.corp.example` in the cache, a recursive client under the stub gets the stub's
  answer. A query on the public route gets the public one.
- **A learned stub is created by the API** with `zone.toml` alone, and a static stub with both files.
- **A server whose only route is a stub** sets RA and resolves under the stub for a recursive client.
- **A stub survives a restart without its primary**, from `stub.zone`.
- **A refresh survives a crash after its rename.** The start reads the new `stub.zone`.
- **A stub past its expire stays expired across a restart.** With the primaries gone, the start reads
  the time in `stub.zone` and answers SERVFAIL under the stub.
- **A stub past its expire answers SERVFAIL** to a recursive client, and a later refresh brings it
  back. A client with RD clear still gets the referral of the parent's cut, or REFUSED.
- **The walk of a stub does not enter the public tree.** After a walk below the stub, the delegation
  store of the public route holds nothing of the stub's zone.
- **A `[[forward]]` with `tls://`** reaches a DoT server and checks its certificate.
- **`POST /api/zones` makes one revision** with both files, and the zone answers.
- **An ignored record is a `422` through the API.** A CNAME added beside an A record through
  `POST /api/zones/{id}/records` answers `422` and names the rule.
- **A record change against an old version is a `409`**, also after a hand edit that kept the
  serial.
- **A record change that touches an ANAME is refused**, and the problem names the hand edit.

## References

- `04-blocking-and-first-deploy/12-reverse-forwarding.md` - the routing classes and `[[forward]]`.
- `08-encrypted-transports/04-encrypted-forwarders.md` - the encrypted destinations.
- `03-config-store-and-api/09-http-api.md` - the routes that waited for this phase.
- `05-recursive-resolver/01-iterative-resolution.md` - the walk that a stub starts.
- `04-blocking-and-first-deploy/12-reverse-forwarding.md` and ADR-051 - an insecure route, which is not
  a negative trust anchor.
- `05-dynamic-updates.md` - the journal that carries a record change.
- [RFC 1034](https://datatracker.ietf.org/doc/html/rfc1034) section 4.3.5 - the timers of a copy of a
  zone.
