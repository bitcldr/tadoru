# Request Coalescing

Tracked in [#15](https://github.com/bitcldr/ariadne/issues/15).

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
key from `02-l1-cache.md` less the fields that do not vary within a moment.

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
pub struct InFlight { /* map from question to a broadcast sender */ }
```

### One sender per question, not a list of waiters

The obvious design keeps a list of channels, one per waiter, and sends the
answer down each. It works and it allocates per waiter, which is the thing the
bound is trying to prevent.

`tokio::sync::broadcast` is the right shape instead: one sender per question,
each waiter holds a receiver, and the answer is cloned to each on send. State
grows with the number of distinct questions, which is bounded, not with the
number of clients, which is not.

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

There is a window that loses a waiter entirely. The leader sends the answer, and
a new request for the same question arrives before the leader removes the
in-flight entry. That request finds the entry, subscribes, and waits for a
message that has already been sent. Nothing arrives, and it waits until its own
deadline.

The fix is one rule: **after subscribing, look in the cache again before
waiting.** The leader writes the cache before it sends, so a waiter that
subscribed too late finds the answer there. A waiter that finds nothing has
genuinely arrived first and can wait.

Every step of the ordering is load-bearing:

1. The leader writes the cache.
2. The leader sends on the channel.
3. The leader removes the in-flight entry.
4. A waiter re-checks the cache after subscribing and before waiting.

### Cancellation, and what `send` returns

A waiter that goes away drops its receiver. `broadcast::send` returns
`Result<usize, SendError<T>>`, and it returns `Err` when every receiver has been
dropped, handing the value back. That is not a failure to propagate: the query's
other job, filling the cache, is already done by step 1.

Neither is it something to discard with `let _`. Both arms carry a number worth
having:

```rust
match tx.send(answer) {
    Ok(waiters) => counter!(COALESCED).increment(waiters as u64),
    // Everybody left before the answer arrived. The cache is already written,
    // so the query still paid for itself.
    Err(_) => counter!(ABANDONED).increment(1),
}
```

`Ok(n)` is the coalescing ratio this feature exists to produce. A climbing
abandoned count means our resolution latency is passing client timeouts, which
is visible no other way. The value inside the `Err` is not needed, because the
leader holds its own `Arc` and the cache write already happened.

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
      the rule necessary, which is that a late subscriber hears nothing.
- [x] Match on the result of `send`: count waiters on `Ok`, count an abandoned
      answer on `Err`.
- [x] Bound the number of distinct questions in flight, refusing past it with
      SERVFAIL. A question already in flight still joins at the bound, because
      it costs nothing new and turning those away would punish the clients this
      feature exists to help.
- [x] Metrics: queries coalesced, answers handed out, abandoned answers,
      distinct questions in flight, and refusals at the bound. Measured on the
      wire: twenty clients asking one name at once produced one upstream query
      and seventeen shared answers, the other three arriving after the cache
      was written.
- [ ] A waiter with the DO or CD bit that joins in the moment between the leader's answer and
      the leader leaving gets SERVFAIL. Such a query reads no cache, so the second look that
      saves any other waiter finds nothing. The entry needs to keep the answer it sent until the
      leader leaves. Review of the recursive mode found it, and it predates that mode.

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
- **A waiter that subscribes after the send still gets an answer.** Force that
  order and assert the waiter returns the cached answer rather than waiting for
  its deadline. Without the re-check this test hangs, which is the point.

## References

- `02-l1-cache.md` - the lookup that happens before this, and the write that
  happens after.
- `01-upstream-client.md` - what the leader calls.
- [tokio::sync::broadcast](https://docs.rs/tokio/latest/tokio/sync/broadcast/) -
  the channel shape this uses.
