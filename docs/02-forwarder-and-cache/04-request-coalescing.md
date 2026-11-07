# Request Coalescing

Tracked in [#15](https://github.com/bitcldr/tadoru/issues/15).

## What

When several clients ask the same question at the same time, send one query
upstream and give every one of them the same answer. The pattern is usually
called single flight.

## Why

A cache turns repeated questions into cheap answers, but only after the first
one comes back. In the window before that, a cache is no help at all: fifty
clients asking for the same name in the same 30 milliseconds produce fifty
misses and fifty upstream queries.

That window is exactly when it matters. A cache entry expiring at a busy moment
is the classic case, and it is worse than it looks: every client that was
relying on that entry arrives at once, which is why it has a name, the
thundering herd. A device that wakes a hundred containers at boot is another.

The bound matters as much as the saving. State that grows with the number of
waiting clients is a way for a client to make us allocate, so the number of
queries in flight has a ceiling and reaching it is an answer, not a wait.

## Spec

There is no RFC for this. It is a property we choose, so the rules are ours and
have to be stated exactly.

A request is **the same** as another when the question matches and the flags
that change the answer match: name compared without case (RFC 4343 section 2),
type, class, and the DO and CD bits (`01-upstream-client.md`). It is the cache
key from `02-l1-cache.md` less the fields that do not vary within a moment. The request
also carries `store_names`, which sits in the key but changes no answer. The map is per policy, so
every request in it has the same value, and it splits nothing today.

A query that goes past the **cache** does not go past this. The Domain Name
System Security Extensions bits are part of the key, so a query that asked to
see what validation hides can only share with another that asked the same way.
What separates such a query is what it may store, not who may share it, and the
first version of this confused the two: it sent one upstream query per client
for every DNSSEC query, which is the herd this file exists to prevent.

That equality holds only while every query carries the same options. The Client
Subnet option of EDNS, the Extension Mechanisms for DNS
([RFC 7871](https://datatracker.ietf.org/doc/html/rfc7871)), would break it: two
clients on different subnets asking the same question want different answers, so
coalescing them is wrong. See the deferred list in `00-phase.md`.

The rules:

- One upstream query per distinct question in flight.
- Every waiter for that question gets the same answer, positive or negative.
- A failure is shared too. If the query fails, every waiter gets the failure;
  the alternative is the herd retrying together the moment the leader gives up.
- A waiter that goes away does not cancel the query. The answer is worth having
  for the cache even when the client that asked has gone.
- The query is bounded by its own timeout, not by how long a waiter waits.
- The number of distinct questions in flight is bounded. Past the bound, a new
  question is refused with SERVFAIL rather than queued.

## Design

Crate: `resolver`. It sits between the cache lookup and the upstream client, and
nothing else needs to know it is there.

```rust
/// Questions with a query already in flight, and who is waiting for each.
pub struct InFlight { /* map from question to a watch sender */ }
```

### One sender per question, not a list of waiters

The obvious design keeps a list of channels, one per waiter, and sends the
answer down each. It works and it allocates per waiter, which is the thing the
bound is trying to prevent.

One channel per question is the right shape instead: one sender per question,
each waiter holds a receiver, and each waiter clones the answer when it reads it.
State grows with the number of distinct questions, which is bounded, not with
the number of clients, which is not.

The channel is `tokio::sync::watch`, which keeps the value it was sent. The
first version used `tokio::sync::broadcast`, whose receiver hears only what is
sent after it subscribed. The next section says what that lost.

The answer has to be cheap to clone for that to hold. `Message<'static>` owns
its buffers, so cloning one copies them. So the value shared is an
`Arc<Message<'static>>`: one allocation for the answer, and a refcount bump per
waiter.

### The leader is whoever inserted

Deciding who sends the upstream query is a race, and the map is the arbitrator.
A single locked operation either inserts a new entry, making that caller the
leader, or finds an existing one, making it a waiter. There is no window where
two callers both believe they are the leader, because there is no gap between
looking and inserting.

The lock is held only for that operation. The upstream query happens after it is
released, which is the whole point: holding a lock across an await would
serialize every question in the server behind the slowest upstream.

### The entry is removed by the leader, once

The leader removes the entry when the query finishes, whether it succeeded or
not. A waiter never removes it. Two rules follow:

- A waiter that arrives after the removal but before the cache is written sees a
  miss and becomes a leader itself. That is one duplicate query in a rare
  interleaving, and the alternative is a lock held across the cache write.
- The cache is written **before** the entry is removed, so the common case is
  that a late arrival finds the answer rather than starting again.

### Subscribing after the answer went out

There is a window between the send and the removal. The leader sends the
answer, and a new request for the same question arrives before the leader
removes the in-flight entry. That request finds the entry and subscribes after
the send.

On a broadcast channel such a waiter heard nothing. The leader then left, the
channel closed, and the client got SERVFAIL. The first fix was a rule: after
subscribing, look in the cache again before waiting. That saved a plain query
whose answer the leader had stored. It did not save a query with the DO or CD
bit and no validator, which reads no cache. It did not save a plain query whose
answer the leader did not store either: a lifetime of zero, an answer the
rebinding check keeps out of the cache, or a flush during the resolution.

So the entry keeps the answer it sent, and the channel is a watch channel. A
watch receiver reads the value already sent, as well as one sent later. The send
is one step, so no order inside the leader can open the window again. A waiter
that joins at any moment before the removal reads the answer. One that joins
after the removal leads a new flight, as the section above says.

The order of the leader:

1. The leader writes the cache.
2. The leader sends on the channel, which keeps the answer.
3. The leader removes the in-flight entry.

A waiter still looks in the cache again after it joins and before it waits.
That is no longer what saves it. It reads the answer at once where the cache has
it, and it reads stale data behind a failure the way the first look does.

The answer lives in the channel. The channel lives while the leader holds it,
and after that while a waiter holds a receiver. A waiter that goes away without
reading frees its share. A join copies nothing: it takes a receiver, which is a
count. A waiter clones the answer when it reads it, under the read lock of its
own channel and not under the lock of the map. That is a reference count for the
pipeline, whose answer is an `Arc`. For root priming it is a copy of the root
delegation, once per waiter, as before.

Since the answer stays until the leader leaves, a waiter that read an answer
only the leader can use waits for the leader to leave before it joins again.
Root priming, the chain questions of the walk and those of a forward do that,
through `Waiting::ended`. A failure of the leader's own budget or deadline, or a
leader that heard nothing, is such an answer. Without the wait, the waiter
joined the same flight and read the same answer at once, again and again, until
the leader left.

### Cancellation, and what is counted

A waiter that goes away drops its receiver. That is not a failure to propagate:
the query's other job, filling the cache, is already done by step 1.

Two counters say how the answer went, and they count clients alone. A client
reads through `Waiting::recv_for_client`, and anybody else through
`Waiting::recv`. The lookup of the server itself, for an ANAME, is no client,
and neither is a prefetch, which reads nothing. An answer counts as handed out
each time a client reads it, the client that started the query included. An
answer counts as abandoned where a client waited for it and no client read it,
such as a client that joined a prefetch and gave up first. That is decided when
the last holder of the question lets go, so a client that joins after the send
counts like any other.

The first version counted at the send, from what `broadcast::send` returned:
the number of receivers, or an error where none was left. A waiter that joined
after the send was then not counted, and its answer counted as abandoned
although it went out. A waiter that dropped its receiver unread counted as
answered.

The handed-out count against the upstream queries is the coalescing ratio this
feature exists to produce. A climbing abandoned count means our resolution
latency is passing client timeouts, which is visible no other way. A leader
that goes away without an answer counts neither.

A waiter that finds the answer in the cache on its second look reads nothing
from the channel, so it is not counted as handed out.

The leader is not a task of its own. It is the caller that happened to be first,
which means a client disconnecting can cancel a query several other clients are
waiting for. So the query runs in a task with its own lifetime, and the leader
waits on the same channel as everybody else. That costs a task spawn per
distinct question and removes a whole class of surprise.

## Tasks

- [x] `InFlight` in `resolver`, keyed by question, holding a broadcast sender.
      Generic over what it shares, so the shape stays in `resolver` while the
      thing shared is the pipeline's own answer type.
- [x] Insert-or-join as one locked operation, with the lock released before the
      upstream query.
- [x] The query runs in its own task, so no waiter's cancellation ends it.
- [x] Share an `Arc` of the answer so a waiter costs a refcount rather than a
      copy. It holds the pipeline's `Answer` and not a `Message`, because the
      answer is what the pipeline has at that point and a message is built per
      client from it anyway.
- [x] Share failures as well as answers.
- [x] Order the finish: write the cache, send, then remove the entry. The
      removal is a `Drop`, so a leader that panics or is cancelled cannot leave
      a question nobody will answer.
- [x] A waiter re-checks the cache after subscribing and before waiting. No
      test forces that window, and the code says so: it is a real race rather
      than an ordering a test can arrange, because the two lookups are
      separated only by the join. What is tested is the behaviour that makes
      the rule necessary, which is that a late subscriber hears nothing. The
      later task below replaced that behaviour, and a hook now forces the window.
- [x] Match on the result of `send`: count waiters on `Ok`, count an abandoned
      answer on `Err`. A later task below moved the count to where a waiter
      reads the answer.
- [x] Bound the number of distinct questions in flight, refusing past it with
      SERVFAIL. A question already in flight still joins at the bound, because
      it costs nothing new and turning those away would punish the clients this
      feature exists to help.
- [x] Metrics: queries coalesced, answers handed out, abandoned answers,
      distinct questions in flight, and refusals at the bound. Measured on the
      wire: twenty clients asking one name at once produced one upstream query
      and seventeen shared answers, the other three arriving after the cache
      was written.
- [x] A waiter with the DO or CD bit that joins in the moment between the leader's answer and
      the leader leaving gets SERVFAIL. Such a query reads no cache, so the second look that
      saves any other waiter finds nothing. The entry needs to keep the answer it sent until the
      leader leaves. Review of the recursive mode found it, and it predates that mode. The
      channel is a watch channel now, which keeps the answer, so a plain waiter whose answer the
      leader did not store is saved too.
- [x] Count an answer as handed out where a client reads it, and as abandoned where a client
      waited for it and no client read it. The count at the send missed a waiter that joined
      after the send, and called its answer abandoned. The plan review of the task above found
      it. The first version of this counted the server's own lookups, and missed a client that
      gave up on a prefetch. Review found that.
- [x] Join a flight at every point around the send of its answer, in `resolver` against a table
      written by hand, and in `pipeline` for a query with DO and no validator and for a plain
      query whose answer has a lifetime of zero. The `test-flight` feature of `resolver` opens
      the hook to the tests of `pipeline`, in a build with debug assertions.

## Testing

- **The saving, measured.** A fake upstream that counts queries and answers
  slowly. Fifty concurrent identical questions must produce one query and fifty
  identical answers.
- **Different questions do not coalesce.** Fifty distinct questions produce
  fifty queries. Without this test, a bug that coalesces everything into one
  answer passes the test above.
- **The failure is shared.** The upstream fails; all fifty waiters get the
  failure, and the upstream sees one query.
- **A waiter leaving does not cancel.** Start two waiters, drop both, and assert
  the cache is filled anyway.
- **The bound holds.** More distinct questions than the limit, and the excess is
  refused rather than queued. Assert the memory used stays flat.
- **The interleaving that produces a duplicate is a test, not a surprise.**
  Force the ordering with a paused clock and assert the second query happens and
  the answer is still correct. A known duplicate is fine; an unknown one is not.
- **A waiter that subscribes after the send still gets an answer.** A hook of
  `InFlight` runs inside the leader's finish, after the send and before the
  leader leaves, so a test joins at that moment with no timing. In `resolver`,
  the joiner reads the answer, and every join point of two waiters around one
  leader is checked against a table written by hand, the next flight included.
  In `pipeline`, the hook holds the leader's task while a second query arrives:
  a query with DO and no validator, and a plain query whose answer has a
  lifetime of zero. Each gets the answer and asks the upstream nothing. A first
  query that ends or panics before its leader sends fails such a test at once,
  rather than leaving it to wait for a hook that never runs. The
  `test-flight` feature of `resolver` opens the hook to the tests of
  `pipeline`, in a build with debug assertions.
- **The counters count what a client read.** A table written by hand covers
  the server's own lookup, a client that leads and reads or gives up, a prefetch
  alone, a client that joins a prefetch and reads or gives up, a client that
  joins after the send, and a leader that leaves with no answer.
- **A waiter waits for the end before it joins again.** In the walk, a waiter of
  a root priming reads the failure of the leader's spent budget while the hook
  holds the leader. It joins once in that time, and it primes when the leader
  has left.
- **The answer lives as long as its last holder.** A late waiter that goes away
  unread frees the answer once the leader has left.

## References

- `02-l1-cache.md` - the lookup that happens before this, and the write that
  happens after.
- `01-upstream-client.md` - what the leader calls.
- [tokio::sync::watch](https://docs.rs/tokio/latest/tokio/sync/watch/) - the
  channel shape this uses, which keeps the value it was sent.
