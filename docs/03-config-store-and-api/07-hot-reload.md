# Hot Reload

Tracked in [#24](https://github.com/bitcldr/tadoru/issues/24).

## What

Turn an activated generation into the running server without a restart. One
immutable snapshot is built from the generation and published, and the query path
reads it without a lock. What cannot change by swapping a snapshot, such as a
listening socket, is bound before the generation is published and served after
it.

## Why

A DNS server that restarts to change a setting empties its cache, and every
client on the network pays for it. The cache is most of what the last phase
built.

A restart also loses the thing that makes a small change safe: if the new
configuration is bad, a running server can keep serving the old one, and a
restarted one cannot.

## Spec

No RFC. This is what ADR-013 costs on the read side.

### The snapshot is immutable and whole

A snapshot is built once, from one generation, and never edited. Everything the
query path needs is in it: the forwarder list, the cache policy, the client
groups, the blocking rules.

Immutable is what makes the read path lock-free, and whole is what makes it
consistent. A query that reads the forwarder list and the cache policy sees both
from the same generation, because there is no moment at which it holds one
snapshot for one and another for the other.

### Publishing is one pointer swap

`arc_swap` holds the current snapshot. Publishing replaces the pointer; a query
that started before the swap finishes on the old snapshot, which is correct: it
was answered under the configuration that was current when it arrived.

This is where `arc_swap` belongs, and `05-latency-based-selection.md` says why
it did not belong there: it publishes something that changes rarely and is read
constantly, which is a snapshot and not a latency average.

### Some things are not in the snapshot

A listening socket, a database connection, a background task's interval. These
are reconciled: compare what is running with what the new snapshot asks for, and
change the difference.

Reconciliation can fail in a way a snapshot swap cannot. Binding a new address
fails when something else holds it, and that is a fact about the machine rather
than about the configuration.

### Preflight, then commit, then publish

The first version of this file published the snapshot and then reconciled, and
rolled back when reconciling failed. Review was right that this leaves a window
where the published snapshot promises a listener that does not exist, and that a
rollback which itself fails leaves the mismatch the other way round.

So the binding happens **before** anything is published:

1. **Preflight.** Bind every new listener, without serving on it. Anything that
   cannot bind fails here, where nothing has changed yet.
2. **Commit.** Reload the query path, start serving on the new listeners, and
   close the ones that are gone.
3. **Publish.** Swap the snapshot pointer.

A failure in step 1 is a failure of the whole activation, reported before the
generation becomes current, and nothing has moved. Step 2 hands an already-bound
socket to a task, which cannot fail, and it has one part that can: installing the
metrics endpoint. That part is not DNS, so it is reported rather than allowed to
refuse a change. A start that was asked for one and cannot serve it says so and
carries on. It used to stop, and review showed what that costs. The
endpoint is installed after the generation is current. A change that failed to install it therefore left a
running server whose next restart refused to come up. A server that will not answer
DNS because a reporting port is taken is the wrong trade. Step 3 is a pointer write
and cannot fail.

The commit comes before the publish, and review found why it matters. The published
snapshot is what a read answers from (`09-http-api.md`). Publishing first let
`/health` report a revision the query path had not loaded yet. In this
order, a reader that sees a revision sees one the server is already running. Both
steps are inside the write path's lock, so no other command interleaves either
way.

That removes the rollback rather than making it work. A rollback that has to
succeed for correctness is a second path with the same failure modes as the
first, and this design has one path.

An address that is already being served is not bound again. The generation that
follows keeps the sockets that address already has, so `SO_REUSEPORT` is not what
makes step 1 possible here: it is what lets several UDP workers share one address.
Rebinding a served address is what a restart does.

### What the commit reloads, and in which order

The query log's switches go first, then the query path, then the cache. Both the
pipeline and the query log's writer leave out what the operator turned off, and the
writer is the last point before the disk: set this way round, the stricter of the two
is always the one nearer the disk. The other order left a moment where the pipeline
was stricter and the writer was not. A row made under the old settings was then
written under them. Found by review (`12-privacy-levels.md`).

The query log's writer also starts knowing nothing. It opens before the configuration
is read, so until the first commit it writes no name and no address, and it folds
nothing into an aggregate. A default of "write everything" meant a top list built in
that moment from names the running configuration had turned off.

### A recovered generation goes through the preflight

Recovery finishes a command the last run left staged. That generation is not always one
this machine can serve now: a port it listens on can have been taken while the server
was down. So recovery runs the same preflight a change does, and a generation
that cannot be served is written off with the reason rather than activated. Without
it the pointer advanced to a revision the next start refused, and an operator was left
editing files to get a server that starts. Found by review.

### Notification, not polling

`tokio::sync::watch` tells anything that watches that a new revision exists. Watch
channels can skip intermediate values, which is exactly right here and exactly
wrong for anything ordered: a watcher that missed revision 8 and sees 9 does the
right thing, because 9 is the truth. That is why this channel carries "there is a
new revision" and never carries the changes themselves.

The listeners and the query path do not use it. They are committed inside the
write path, under its lock, which is stronger: the commit cannot be late and two
changes cannot overtake each other. Review found what the weaker version costs.
Two commands could both bind before either committed, and the second one then
decided against listeners the first was about to change, which left the server
listening nowhere.

### What a client sees during a change

Queries in flight finish under the configuration they started with. Queries that
arrive after the swap use the new one. There is no window in which a query sees
half of each, and no query is refused because a change is happening.

The cache is not cleared, and it is not keyed by the revision either. It is keyed
by the settings that decide what an answer **is**, which today is the upstream
list. That is ADR-004's rule applied to the thing it protects rather than to every
change.

Two upstreams can answer one name differently, which is what split horizon means.
So an answer fetched from the old list is not an answer under the new one: the key
moves, the old entries stop being found, and they age out. A cached **failure**
goes the same way, and that is the case that made the rule necessary. Review found
that a failure recorded against a dead upstream otherwise suppressed every query
after a working upstream replaced it.

Everything else in this phase is about timing and retries. A changed deadline does
not make a stored answer wrong, so the key does not move and the cache survives,
which is the point of the whole feature.

The questions in flight are per policy, which is stricter. Fifty clients still
cost one upstream query, and a client whose policy is not the leader's is not one
of the fifty. Sharing them across a change let a query under new timeouts wait for
a leader running the old ones, and the answer it got was fetched under a policy it
never saw.

The TTL bounds are the one place where a change reaches what is already stored,
and it does not. New bounds apply to what arrives after them. An entry already
stored keeps the TTL it was stored with, because a bound that rewrote it enforces
a number that was not in force when the answer came.

## Design

Crate: `config` builds the snapshot; `pipeline` and `server` read it.

```rust
/// Everything the query path needs, from one generation.
pub struct Snapshot {
    pub revision: u64,
    pub server: ServerConfig,
    pub clients: ClientConfig,
    pub blocking: BlockingConfig,
}

/// The published pointer. Cheap to read, and read on every query.
pub struct Live {
    current: ArcSwap<Snapshot>,
    changed: watch::Sender<u64>,
}

impl Live {
    /// Lock-free, and the only thing the query path calls.
    pub fn load(&self) -> Guard<Arc<Snapshot>>;
}
```

### Building the snapshot is part of validation

A generation that validated has to be able to build a snapshot, and the way to
guarantee that is to build one during validation rather than after activation.
`03-generations.md` stages, validates and then activates; building the snapshot
is part of the validating.

The first version built it after activation and said a failure was a bug to be
logged. Review pointed out that this leaves the generation active with the old
snapshot serving, so `/health` reports a revision the server is not running.
Building during validation means that state does not exist.

### What was built, and where it differs from the sketch above

`Snapshot` holds `revision`, `node` and `server`. `clients` and `blocking` arrive
with phase 04, which is where those files arrive. `node` is in it because the
listener reconciler reads it. A reconciler that read the file instead acts on
whatever the file says, which is not always the generation being published.

`Live` is what the sketch says: an `ArcSwap<Snapshot>` and a `watch::Sender<u64>`.
It lives in `config`, and the config manager publishes into it after the pointer
flip.

The query path does **not** read `Live`. `pipeline` keeps its own
`ArcSwap<Policy>`, and the binary translates a snapshot into it with
`DnsService::reload`. Two reasons. The pipeline stays free of `config`, so a test
of the query path builds settings rather than a configuration store. And the
policy holds what was **built** from the settings beside them, which is the
forwarder and its latency history. That history is measured rather than
configured, so it is carried across a reload when nothing it was measured against
changed. That is the upstream list, the alpha, and the upstream timeout. The
timeout is in the list because a sample of an upstream that did not answer is the
timeout itself, so averages taken under one timeout are not comparable with
averages taken under another. Review found that one. Rebuilding the history for
any other change sends the next queries to whichever upstream comes first in the
list instead of to the one answering fastest.

The cache reloads its bounds and its budget in place, through `Cache::reload`.
The bounds are one atomic word rather than two. Both are read on every insert, and
a pair read from two words can be a floor from one generation with a ceiling from
another. A smaller budget evicts at once rather than at the next insert. It also
rebuilds the counting table, whose own bytes count towards the budget.

### The reconcilers

One per thing that cannot be swapped: listeners now, and later the blocklist
downloader and the zone loader. Each takes the new snapshot, compares, and
changes the difference.

The listener reconciler lives in the **binary**, not in `config`. It has to bind
sockets, which means calling `server`, and `config` is below `server` in the crate
map. So the config manager takes a preflight closure and the binary hands one in.

Three things are restart-only, and all three are named here rather than left to be
discovered. The metrics endpoint installs a process-wide recorder that takes one
address for the life of the process, so moving it **or turning it off** is a
restart. The UDP worker count is read when an
address is bound. Changing it for an address that is already served is a restart
as well. The grace window of the clock gate is a third: the gate only shortens it, so
a longer `clock_grace_minutes` waits for the next start
(`07-dnssec-validation/05-clock-sanity-gate.md`). Every other setting in `node.toml`
and `server.toml` takes effect on the next query.

## Tasks

- [x] `Snapshot`, built from a generation, holding everything the query path
      reads.
- [x] `Live` over `arc_swap`, with `load` on the query path. The query path reads
      the pipeline's own pointer, which the binary fills from the snapshot. See
      the Design section for why.
- [x] `watch` channel carrying the revision number and nothing else.
- [x] Build the snapshot during validation, so activation cannot fail on it.
      `validate` returns the checked values rather than `()`, so there is one
      reading of the files and not two that can disagree.
- [x] Preflight: bind new listeners before publishing, and fail the activation
      there when one cannot bind.
- [x] Commit, then publish: serve on the new listeners, close the ones gone, and
      publish the snapshot last so a read never sees a revision that is not
      running.
- [x] Report the running revision as a metric, `dns_config_running_revision`. On
      `/health` when `09-http-api.md` builds it.
- [x] Replace the phase 02 constants with reads from the snapshot: the cache
      budget, the TTL limits, `alpha`, the retry policy, the upstream list.
- [x] A start reads the **generation** rather than the config root. A
      half-finished projection, or an edit the pass left unjudged, then changes
      what an operator reads and not what the server answers with.

### Limits worth naming

Seven things this does not do, found by review and left as they are rather than
half fixed.

The TTL bounds an insert applies come from the cache rather than from the policy
the query is holding. So a query that started under the previous generation and
stores its answer after a change stores it under the new bounds. The answer is the
same either way, and what differs is how long this server keeps it, by one query.
Threading the bounds through every cache call would make the cache stateless about
policy, which is the better shape and a change to its API rather than to this
feature.

A shrink can evict more than the new budget strictly needs. The map's spare
buckets are counted, and they can only be given back once the entries that needed
them are gone, so the first pass measures a cost the second pass removes.

The preflight and the commit run with the configuration lock held, so they must
not call back into the config manager, and a long eviction under a shrink holds
that lock for as long as it takes. A configuration change is rare and this is
milliseconds; a comment on each hook says so.

At startup a pass with several edited files applies one command per file, and each
one commits as it goes. So the server can answer under an intermediate revision
for a moment, which is what happens while it runs as well.

A TCP connection open on an address the new generation dropped keeps working
until it goes idle. That is ten seconds at most (`06-tcp-transport.md`).
Committing a generation stops the accept loop, and each connection it accepted
belongs to its own task. Killing those means the accept loop owning them, which
is a change to the transport rather than to this feature.

`store_names` and `store_clients` are settings nothing reads yet. They arrive in
the snapshot and take effect for the query log in `11-query-log.md`, which is
what writes the rows they are about.

`cache_bytes` is a budget per shard with a floor of 32 kibibytes. The shard count
comes from the machine, so a small number asks for less than it gets. The prose
above the setting in the default `server.toml` says so. The floor is what a shard
costs before it holds anything.

A revision is a bare `u64` here, and `06-rust-style.md` asks for a newtype. Every
layer already spells it that way, from `control.sqlite` to the audit rows. So the
newtype is one change across the whole write path rather than part of this one.

## Testing

- **A setting changes without a restart.** Change the forwarder list, and assert
  the next query goes to the new upstream and the cache still holds what it did.
- **A query in flight finishes on its own snapshot.** Hold one with a slow
  upstream, change the configuration, and assert the answer matches the old
  policy.
- **The cache survives a change**, which is the whole point. Assert the hit
  count keeps climbing across a revision.
- **A listener that cannot bind fails the activation before anything moves.**
  Point one at a port something else holds, and assert the previous revision is
  still current, the old listener is still answering, and no new revision was
  written.
- **A snapshot that will not build is refused at validation**, so no generation
  is ever active with the previous snapshot serving.
- **Load under change.** Queries on several threads while revisions are applied
  in a loop, asserting every answer is complete and none is refused.

## References

- ADR-013 (generations) and ADR-004 (the generation in the cache key) in
  `00-project/02-decisions.md`.
- `03-generations.md` - what activation does before this starts.
- `05-latency-based-selection.md` - why `arc_swap` is right here and was not
  right there.
- [arc_swap](https://docs.rs/arc-swap/) - the pointer this publishes through.
