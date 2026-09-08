# Hot Reload

## What

Turn an activated generation into the running server without a restart. One
immutable snapshot is built from the generation and published; the query path
reads it without a lock. What cannot change by swapping a snapshot, such as a
listening socket, is reconciled separately and can be rolled back.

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

### Preflight, then publish, then commit

The first version of this file published the snapshot and then reconciled, and
rolled back when reconciling failed. Review was right that this leaves a window
where the published snapshot promises a listener that does not exist, and that a
rollback which itself fails leaves the mismatch the other way round.

So the binding happens **before** anything is published:

1. **Preflight.** Bind every new listener, without serving on it. Anything that
   cannot bind fails here, where nothing has changed yet.
2. **Publish.** Swap the snapshot pointer.
3. **Commit.** Start serving on the new listeners and close the ones that are
   gone.

A failure in step 1 is a failure of the whole activation, reported before the
generation becomes current, and nothing has moved. Steps 2 and 3 cannot fail:
one is a pointer write and the other is handing an already-bound socket to a
task.

That removes the rollback rather than making it work. A rollback that has to
succeed for correctness is a second path with the same failure modes as the
first, and this design has one path.

`SO_REUSEPORT`, which the UDP transport already uses, is what makes step 1
possible: the old listener still holds the address while the new one binds it.

### Notification, not polling

`tokio::sync::watch` tells the reconcilers that a new revision exists. Watch
channels can skip intermediate values, which is exactly right here and exactly
wrong for anything ordered: a reconciler that missed revision 8 and sees 9 does
the right thing, because 9 is the truth. That is why this channel carries "there
is a new revision" and never carries the changes themselves.

### What a client sees during a change

Queries in flight finish under the configuration they started with. Queries that
arrive after the swap use the new one. There is no window in which a query sees
half of each, and no query is refused because a change is happening.

The cache is not cleared. Entries carry the generation in their key (ADR-004),
so a lookup under the new generation misses and the old entries age out.
Clearing would be simpler and would empty the cache on every settings change.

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

### The reconcilers

One per thing that cannot be swapped: listeners now, and later the blocklist
downloader and the zone loader. Each takes the new snapshot, compares, and
returns whether it succeeded.

They run in a fixed order, and a failure stops the rest: half-reconciled is
worse than not reconciled, and the rollback that follows has less to undo.

## Tasks

- [ ] `Snapshot`, built from a generation, holding everything the query path
      reads.
- [ ] `Live` over `arc_swap`, with `load` on the query path.
- [ ] `watch` channel carrying the revision number and nothing else.
- [ ] Build the snapshot during validation, so activation cannot fail on it.
- [ ] Preflight: bind new listeners before publishing, and fail the activation
      there when one cannot bind.
- [ ] Publish, then commit: serve on the new listeners, close the ones gone.
- [ ] Report the running revision on `/health` and as a metric.
- [ ] Replace the phase 02 constants with reads from the snapshot: the cache
      budget, the TTL limits, `alpha`, concurrent forwarding, the upstream list.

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
