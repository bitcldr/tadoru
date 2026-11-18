# Resolver and Forwarders

Tracked in [#566](https://github.com/bitcldr/tadoru/issues/566).

## What

This feature adds the settings of resolution and of forwarders of the console of the reference
server that Tadoru lacks.

- `forwarder_timeout_ms` and `forwarder_retries` set the wait and the retries of forwarders apart
  from those of recursion. Absent, forwarders keep `upstream_timeout_ms` and `max_retries`, as
  today.
- `forwarder_concurrency = 2` asks two forwarders at once and takes the first answer that passes
  every check. It is 1 by default, as today. This is the open task of
  `02-forwarder-and-cache/05-latency-based-selection.md`.
- `recursion_parallel`, 1 to 3, asks that many name servers of a zone at once in the recursive mode.
  It is 1 by default, and `hedge` keeps its meaning beside it.
- `denial_without_soa_ttl`, 0 to 300 seconds, keeps a denial that carries no SOA record in the cache
  for that long. It is 0 by default, which keeps none, as today.
- Two new forms of a forwarder: `tcp://` for plain DNS over TCP alone, and `h3://` for DNS over
  HTTPS over HTTP/3.
- `ecs_network` names a network that the operator declares. The recursive mode sends it in the EDNS
  Client Subnet option in place of the network of the client.
- The console offers a catalog of public forwarders. `GET /api/forwarders/catalog` gives each
  service of a table that is built into the server: what it filters, its transports and its privacy
  policy.

A forwarder is an entry of `forwarders` or of the `to` of a `[[forward]]`. An upstream is one
address of a forwarder (`02-forwarder-and-cache/05-latency-based-selection.md`). A denial is an
answer of NXDOMAIN, or of NOERROR with no record of the type asked (NODATA). A bare denial is a
denial with no SOA record in its authority section.

## Why

The forwarders field and the Resolving tab of the console wait for this feature. The rows of
`tadoru-console/docs/07-parity/00-phase.md`, "Where each function goes", are:

- "Retries and a timeout of forwarders, concurrent forwarding", on DNS, Resolving tab
- "Parallel queries of recursion", on DNS, Resolving tab
- "A TTL for a denial without an SOA, and a fixed ECS network", on DNS, Cache and DNSSEC tab
- "`tcp://` forwarders, DoH forwarders over HTTP/3, public forwarders", on DNS, the forwarders field

The row "A catalog of public forwarders (11.05)" of
`tadoru-console/docs/99-reference/server-requests.md` names the catalog.

Without it:

- A forwarder far away and a name server near by share one timeout. A timeout long enough for one is
  too long or too short for the other.
- A forwarder that answers slowly now and then costs a client the whole wait. A second forwarder
  asked at the same time can answer first.
- A slow name server costs the walk three times its own average before the hedge asks another.
- A network that blocks UDP to a forwarder has no plain way to reach it over TCP.
- A forwarder that speaks HTTP/3 alone is out of reach.
- A server whose walk leaves through a tunnel or a hosted network gets answers placed for that
  network, not for the network of its clients.
- An operator types the address of a public resolver by hand, with the name of its certificate.

## Spec

- [RFC 7766](https://datatracker.ietf.org/doc/html/rfc7766) sections 6.2.1 and 8: a client over TCP
  reuses its connection, can send several queries on it at once, and puts a length of two octets in
  front of each message.
- [RFC 2308](https://datatracker.ietf.org/doc/html/rfc2308) section 5: a resolver does not cache a
  negative answer with no SOA, as a strong advice. The section warns that two resolvers can pass
  such a denial back and forth, so that it lives on with no end. This feature lets an operator keep
  a bare denial for a short time that the operator sets, off by default. ADR-341 records the
  departure and its risk.
- [RFC 9114](https://datatracker.ietf.org/doc/html/rfc9114): HTTP/3 over QUIC, with the ALPN
  (Application-Layer Protocol Negotiation) `h3`. Section 6.2 asks each side to let its peer open at
  least three unidirectional streams, for the control stream and the two QPACK streams.
- [RFC 8484](https://datatracker.ietf.org/doc/html/rfc8484) section 5.2: DoH can use any version of
  HTTP, and HTTP/2 or later is recommended.
- [RFC 7871](https://datatracker.ietf.org/doc/html/rfc7871) sections 10, 11.1 and 11.3: the option
  is off by default. An IPv4 address is cut to 24 bits and an IPv6 one to 56. An authoritative
  server ignores a network that is not routable. Section 10 tells a resolver behind NAT (network
  address translation) not to send its own external address. ADR-341 records how `ecs_network`
  departs from it.
- [RFC 9457](https://datatracker.ietf.org/doc/html/rfc9457): each refusal of a route is a problem
  with a stable rule token.

## Design

Crates: `core` for the forms of a forwarder and the bare denial. `config` for the settings, their
checks and the catalog. `resolver` for the TCP and the HTTP/3 transports, the exchanges of a race
and the parallel queries of the walk. `pipeline` for the judgement of a race, the bare denial and
the fixed network. `cache` for the bare denial. `api` for the catalog route. `tadoru` for the
wiring.

### The wait and the retries of forwarders

`server.toml` gains two settings:

| Setting                | Default                            | Range           | What it does                                       |
| ---------------------- | ---------------------------------- | --------------- | -------------------------------------------------- |
| `forwarder_timeout_ms` | The value of `upstream_timeout_ms` | 100 to 10000 ms | How long to wait for one forwarder before the next |
| `forwarder_retries`    | The value of `max_retries`         | 0 to 10         | Attempts after the first failure, for a forwarder  |

- Absent, a forwarder keeps `upstream_timeout_ms` and `max_retries`, so a file of today runs as it
  does. The schema gives the default as the text "the value of `upstream_timeout_ms`", as feature 01
  did for `ns_ttl`.
- The walk of the recursive mode keeps `upstream_timeout_ms`. `upstream_timeout_ms` and
  `max_retries` act on a forwarder where the new keys are absent. `max_retries` never acted on the
  walk, which takes no count of retries from `server.toml`. Their rows in `manual/configuration.md`
  say so. The first plan said that both keep their meaning for the walk, and review found the
  retries wrong.
- The check refuses a `forwarder_timeout_ms` past `resolution_deadline_ms`, as it refuses
  `upstream_timeout_ms` there today.
- The keys apply to the ordinary list and to each `[[forward]]`. A `[[forward]]` takes no key of its
  own: one wait for every forwarder keeps the file plain.
- `Resolution::attempts` keeps its rule: at least one attempt for each upstream, whatever the count
  of retries.
- In code, `build_forwarding` in `tadoru/src/main.rs` builds the `Resolution` of each forwarder from
  the new keys, and the walk keeps the keys of today.

### Concurrent forwarding

`forwarder_concurrency` in `server.toml`, 1 or 2, 1 by default. With 2, a question that a client
waits for, and that goes to a forwarder, goes to two upstreams at once. The parked plan of
`02-forwarder-and-cache/05-latency-based-selection.md` named two points that decide the design: a
fast answer must not win before it is judged, and a loser must not outlive its resolution. Both are
below.

#### Who does what

`resolver` sends and receives. `pipeline` judges. The two meet at one type.

- `resolver::Resolution::race` holds the exchanges of one forwarded question, in the task of the
  resolution. It gives each reply as a candidate, in the order of arrival, through `Race::next`. A
  candidate passed the checks of one upstream's reply: the ID, the question, the case where the case
  was randomised, and the scrub of what nobody asked about.
- The loop of judgement lives in `DnsService::fetch`. It must live there, because rebinding
  protection is `DnsService::rebound`. That check reads the flattened store of `DnsService`, and the
  answer after the exit trim of ADR-179.
- `Forwarder::forward_traced` splits in two. `Forwarder::race` starts the race. `Forwarder::judge`
  takes one candidate through validation and the exit trim, as `forward_traced` does for one reply
  today. Then `fetch` calls `rebound` on the result.
- While a judgement runs, `fetch` keeps polling `Race::next`, in one `select!` with the judgement.
  So the other exchange goes on, and its time is measured. A candidate that arrives during a
  judgement waits for its turn.
- The first candidate that passes judgement wins. `fetch` calls `Race::settle`, which drops every
  other exchange. Then `fetch` goes on as it does today for one reply: the scrub of volunteered
  records, and the write to the cache.

#### Judgement (decision 299)

The order is the order of today: validation first, then rebinding protection. Rebinding protection
reads the answer that validation and the exit trim leave. A Bogus answer fails whatever addresses it
holds. A candidate wins only where it passes these steps:

1. Its response code is not SERVFAIL, REFUSED, NOTIMP or FORMERR.
2. With `dnssec_validation` on for the route, its verdict is not Bogus.
3. `rebound` gives `Ordinary` or `Allowed`. An `Allowed` candidate passes. As today, its answer goes
   to the client that asked and not to the cache. A `Refused` candidate fails.

Where no candidate passes, one reply goes out, by this rank (the maintainer, 2026-11-09, Q3 (a)):

1. A candidate that ran out of a share of the budget that an earlier one reduced: SERVFAIL, costly,
   with no failure entry and no hold (decision 346).
2. A Bogus candidate, so a client with CD still gets the Bogus data (`fail_bogus`), as it does
   today.
3. A candidate whose chase gave no verdict, of either kind.
4. A candidate that rebinding protection refused: the refusal of today, with its source, its
   upstream and its verdict.
5. The route's own answer: the failure reply that `rejected` in `Resolution` keeps, or, where no
   upstream replied with one, the error of today, such as the timeout.

Two candidates of one rank go to the earlier one. The rank reads why each candidate failed, not
the code of its answer, so two SERVFAIL answers of different causes rank apart (`fallback`, task
7b).

No candidate writes its answer to the cache before it wins. Validation fetches DNSKEY and DS answers
on the route of the answer, as today, and those go to the cache as today. They are true whichever
candidate wins. A candidate that fails a step leaves nothing of its own answer in the cache.

Blocking and the other rules of the pipeline judge the winner after the race, as they judge the
answer of one upstream. They are rules of policy, not tests of a reply, so a second candidate does
not get a turn there.

#### Shared budgets

A race judges one candidate at a time, so validation stays sequential, and the budget of the
question moves from one judgement to the next.

- The share of `Spend` (ADR-048, ADR-179) goes to the judgement of the first candidate, through
  `Spend::take`. At its end, `Spend::give_back` returns what is left, and the next judgement takes
  that. A candidate never gets a fresh share. So a race spends at most the budget of one question:
  its queries, its 128 signature checks with 16 failed, and its 2400 NSEC3 hash calls.
- Where the caller gives no `Spend`, `fetch` builds one for the race with `Spend::until` and the
  deadline of the question. So no race gives a fresh budget to each candidate.
- A judgement that runs out of budget fails that candidate. It does not write a failure to the cache
  while another exchange can still reply.
- A candidate that runs out of a share that an earlier candidate reduced fails for this question
  alone: SERVFAIL, costly, with no failure entry and no hold, as point 6 of ADR-179 says for a later
  half (decision 346, review A341-001). The cost: a fast reply that spends the budget makes the
  question fail once, while a slow Secure reply is still on its way. The next question asks again.
- The deadline is the one deadline of the question, `resolution_deadline_ms`.

#### The scheduler of a route

A race is one scheduler for the route, not two loops of retries. Task 4 first moves one attempt of
the loop of `Resolution` into a step of its own, with no change of behavior. Task 5 then runs that
step for each member of a pair.

- The scheduler keeps one cursor in the order of `UpstreamHealth::order`, one deadline, and one
  table of allowances.
- Each exchange is one attempt of `Resolution::attempts`. A race of two spends two.
- Where both exchanges of a pair fail, the scheduler starts the next pair: the next two upstreams in
  the order, or one where one is left. It goes on until the attempts or the deadline end.

Each exchange has a turn, which says whether it waits out the backoff and whether it counts in
`dns_upstream_retries_total`. The backoff comes once before a pair, so only its first member waits.
A member can take the place of one that sent nothing, after a skip or a move to an open connection.
It then has the turn of a second member.

| Turn          | Exchange                                    | Backoff before it | Counts a retry |
| ------------- | ------------------------------------------- | ----------------- | -------------- |
| `First`       | The first member of the first pair          | No                | No             |
| `Beside`      | The second member of the first pair         | No                | No             |
| `Retry`       | The first member of a later pair            | Yes               | Yes            |
| `RetryBeside` | The second member of a later pair           | No                | Yes            |

One attempt at a time takes `First`, then `Retry` for each attempt after it, as today. Task 5a
split the step of an attempt in two halves, `Schedule::place` and `Schedule::ready`. The wait of
the backoff comes between them, so a race keeps a place across a wait that it can drop. The order
of the checks stays as it was. An address whose alias chain cannot be walked is skipped before the
backoff and the retry count. An address with no allowance left is skipped after both.

It keeps each rule of the loop of today:

- the backoff between attempts
- the move to an open connection after `NoSocketsLeft`
- the skip of an address whose alias chain cannot be walked
- the memory of the addresses that refused the OPT record
- the rest of a silent upstream and the probe that ends it
- the best failure reply, `rejected`

With three upstreams where only the third answers, the question gets that answer.

#### The pair, and fresh samples (decision 298)

- The pair is the first two upstreams of the order.
- An exploration turn (`UpstreamHealth::choose`) sends the explored upstream alone, with no race. So
  a slow upstream that never wins a race still gets a sample at each turn of exploration, as today.
  The share of those turns stays as it is.
- An upstream with no sample goes alone too (the maintainer, 2026-11-09). The order puts it first,
  before any comparison. In a race, a slow upstream with no sample can lose every race. Each loser
  is dropped with no sample, so that upstream then never gets one, and it stays first in every
  order. An upstream with no sample that keeps meeting a shortage of this machine gets no sample,
  as today. It still goes alone, and the next upstream answers.
- The choice of the first upstream says why it was chosen, in the same call that moved the counters
  of the turns. `UpstreamHealth::choose_among` answers a `Choice` with the reason `Only`,
  `Unknown`, `Fastest` or `Explore`, and `Order::sampling` is true for `Unknown` and `Explore`. A
  second read of a counter can see the turn of another question, so the order never reads one
  again (review RACE-07).
- Where only one upstream is not at rest, the query goes to it alone.
- A `[[forward]]` races inside its own `to`.
- Both queries ask the same question. A server that sees both can tell that they are one question.

#### Background work (decision 305)

Background work runs with `forwarder_concurrency` 1 and `recursion_parallel` 1, whatever the file
says. That is a prefetch, and each resolution of `Trigger::Background`. So the extra queries of a
race or of a group are spent only on a question that a client waits for. ADR-039 halves the places
of background resolutions, and this keeps each of them to the queries of today. A test holds it.

As built in task 10, the offer of a question carries it (`resolver::Offer::waited_on`). The offer
of a question is the state that every exchange of it shares, and it reaches every walk of the
question. So a walk of work that nobody waits on sends no group in any of these places:

- the walk of its route, from the root or of a stub, in either mode
- the lookup of the address of a name server inside that walk, through the walk from the root or
  through another stub, because the lookup runs on the walk state of the question (review
  RP10-P-002)
- each chain question of the chase of its reply, on whatever route the chase takes, because the
  chase passes the offer of the question on (review RP10-P-001)

`Service::fetch` reads the trigger, and `Forwarder::forward_for` builds the offer of the question
with it. A walk at 1 is the walk of before, so it can still hedge, and it can race the two
families of a server with no sample.

The work of the server outside `fetch` has its own rule (review RP10-P-004):

- The fetch of the root keys by the anchor task asks `. DNSKEY` with an offer of work that nobody
  waits on, so its walk sends no group.
- The probe of a negative trust anchor walks to the name with that offer too, from the root or in
  a stub, and the chain questions of its judgement take it. It still asks each server of the zone
  of the name, up to eight, at once, as it did before: that is the coverage that RFC 7646 section
  4 asks for, and no group.
- The probe of the signatures of the routes at a reload passes over a route that walks, so the
  setting does not reach it.

#### The loser (decision 298)

At `Race::settle`, the scheduler drops each exchange that did not win. After that:

- It starts no new attempt, no retry, no stream after TC, no retry without the OPT record, and no
  validation query for the loser.
- A write that started finishes, inside the connection task of DoT, DoH, DoQ, `tcp://` or `h3://`.
- A connection that the pool started to open goes on to open in its own task, bounded by the connect
  limit of the pool (5 seconds) and by the socket budget. It then serves the next query, or closes
  when it idles.
- A blocking job of validation that started runs to its end, and its result is dropped. Its spend
  stays counted.

So the work of a loser is bounded, and no new query of it leaves after the win. The parked plan read
the loser in a task of its own, for a sample. This design does not, so that task cannot outlive the
resolution or hold a place of `max_concurrent_resolutions` (ADR-039).

#### A loser on a shared connection

A DoT connection holds at most `MOST_PENDING` (100) queries. When `DRAIN_AT` (16) of them are
abandoned at once, it drains: it refuses new queries and closes (`resolver/src/dot.rs`). That rule
finds a server that stops answering. A race abandons a written query on the slower upstream at each
win. So the rule as it is drains a live connection again and again.

- An entry that `Race::settle` drops is marked settled. It does not count toward `DRAIN_AT`.
- `settle` drops the caller of the entry, and with it the timeout of that caller. So the connection
  gives a settled entry a deadline of its own: the moment of its write plus the timeout of the
  forwarder, which is the write limit that the frame carries. Task 6 chose this over the deadline of
  the attempt, which the connection does not hold (review T6-03).
- At that deadline, a settled entry with no reply becomes an ordinary abandoned entry, and counts
  toward `DRAIN_AT` as today. So a dead upstream still drains.
- A settled or abandoned entry keeps its ID, and its place of `MOST_PENDING`, until its reply comes
  or the connection closes, as a written ID stays taken today. So a new query on the connection
  never takes the ID of a query that can still get a reply. A late reply reaches nobody.
- The pending table of `tcp://` follows the same rules.
- As built in task 6: `Schedule::lose` marks the `Sends` of the exchange settled before it drops
  the exchange. An entry whose query leaves with that mark, after its frame was written and before
  the deadline, keeps the deadline. The count of abandoned entries is read when a query leaves, as
  before, and when a query asks. An ask that finds 16 due starts the drain and is refused. Where no
  query waits on the connection, it closes at that ask, because no query is left to close it. The
  connection is noted for its key until its stream dropped, after the socket of the stream went
  back to the budget. Every replacement of that key, whoever opens it, waits for that before it
  takes a socket (reviews T6-001, T6-V2-01, T6-V2-02).

#### Accounting

Each exchange and each sample is counted once.

- `dns_upstream_queries_total` counts one exchange at its end, in `UpstreamClient`, as today. The
  stream after TC and the retry without OPT are inside the one count. An exchange that
  `Race::settle` drops never reaches its end, so `settle` counts it once, under its protocol.
- `dns_upstream_chosen_total` counts each exchange, in `UpstreamHealth::record` for one that ended,
  and in `UpstreamHealth::count` for one that `settle` drops.
- `dns_upstream_retries_total`: the second exchange of a pair is not a retry. Each exchange after
  the first pair is a retry, as each attempt after the first is today.
- An exchange that ends with a reply or a timeout before `Race::settle` records one sample with
  `UpstreamHealth::record`. The sample is the time on the wire, not the time of judgement. A reply
  with a failure code, or a timeout, takes the penalty of a failure, as today.
- A reply that fails judgement after it arrived keeps its sample of time. Its failure of judgement
  does not penalise its speed, because the speed is true.
- An exchange that `Race::settle` drops while it waits records no sample and no penalty.
- A new counter, `dns_forward_races_total{outcome}`, counts the races by how they ended: `first`
  where the first candidate to arrive won, `later` where another candidate won, and `none` where
  none passed.

`manual/observability.md` gives the rows of these four counters.

#### The path of a race

The query log names the upstream of the last `Answer` step of the path that a server replied to
(`Path::answered`). So a race keeps the steps of each exchange apart.

- Each exchange records into a path of its own, and so does the judgement of a candidate.
- The selected reply is the reply that goes out: the winner, or where no candidate passes, the
  reply that the rank of that case picks, a candidate or the route's own answer. Its exchange keeps
  its own outcome, a failure code included.
- At the end of the race, the race joins the paths into the path of the question. It keeps room for
  the step of the selected reply first. `Path::absorb` keeps at most `MAX_STEPS` (64). So the race
  joins the other steps into what is left. It counts each step past it in `left_out`, as `absorb`
  does today.
- The steps of the other candidates go first, each marked `Outcome::Lost`, as the walk marks the
  loser of a hedge. The step of the selected reply goes last, so `Path::answered` reads it.
- So the query log names the upstream of the reply that went out, even where another one replied
  during the judgement, and even where the steps of a judgement fill the path.
  `10-web-console/06-query-log.md` says so.

#### The bounds

- A raced question takes one place of `max_concurrent_resolutions`, as it does today.
- An exchange holds one socket of the budget at a time. A datagram exchange closes its socket before
  its stream after TC opens (`UpstreamClient`). So a race holds at most two sockets at once. The
  validation of a candidate queries the same route, and holds one more while it runs.
- The socket budget (`SocketBudget`, 1024) stays the hard bound. Where it has no socket for the
  second exchange, the race runs with one, as one upstream does today. A socket that the budget
  refuses to the validation of a candidate fails that candidate, as it fails a single answer today.
- The validation of a candidate that sends a chain question to a walk holds what the walk holds:
  three sockets with `recursion_parallel` 3. So a race with a validation in flight holds four at
  its worst ("Parallel queries of the walk", "The bounds").
- Pooled connections of the encrypted forwarders and of `tcp://` hold their sockets of the budget
  outside any resolution, up to the size of their pools, as today.
- `max_concurrent_resolutions` keeps its range, 1 to 1024. Its row in `manual/configuration.md` says
  what one resolution holds at its worst with the new counts. It does not refuse a product, as
  today.

### Parallel queries of the walk (decision 302)

`recursion_parallel` in `server.toml`, 1 to 3, 1 by default. At the first exchange with a zone, the
recursive mode sends up to that many queries at once. They go to the first addresses in the order of
`05-recursive-resolver/05-ns-selection.md`, one query to each address.

- With 1, the walk is the walk of today. `hedge` works as today: a second address where the lead
  takes three times its average. The race of the two families of a server with no sample, in the
  mode `enabled`, stays as it is.
- With 2 or 3, the first exchange is parallel, so `hedge` adds nothing there. It stays a setting,
  and its row says that it acts only where `recursion_parallel` is 1. One name per thing: `hedge` is
  the late second query, and `recursion_parallel` is the count of the first ones.

#### The group

The queries of one first exchange are a group. `Iteration::race` grows from two halves to a group of
up to three members.

- The members are distinct addresses. Two names of a server that share one address are one member.
- The members are addresses known now. The group does not wait for the address of a name server to
  resolve. Where fewer addresses are known than the count, the group is smaller.
- An address needs no sample to be a member, because no wait is measured against its average. The
  order puts an address with no sample first, so the group also measures it.
- A query that carries part of a client's address goes alone, as it does not hedge today
  (`Iteration::hedge_for`). Its copies can go to servers that differ in support for the option, and
  the checks of the reply read the one that went out.
- So with `ecs_send` on, and more so with `ecs_network`, most queries below a public suffix carry
  the option. Then `recursion_parallel` and `hedge` act only where no option goes. Those are the
  queries to the root, the top-level domains, the public suffixes and the zones of `ecs_exclude`.
  The rows of both settings in `manual/configuration.md` say so.

#### Admission

Today `hedge_for` asks `Walk::permits(2)` once, before the lead goes out, so the room for both
halves is known before either reply (`05-recursive-resolver/05-ns-selection.md`). `Walk::permits`
reads the queries that are left, and reserves nothing.

- The group asks `Walk::permits` once, before its first send, for the count of its members. Where
  the walk has room for fewer, the group is that many.
- Where the socket budget refuses a member its socket, the group goes on without it. The refusal is
  local, so it does not count against the server, as the half of a hedge with no socket does today.
- Each query counts against the 64 queries of one resolution. So a walk with 3 runs out of its
  budget sooner on a zone of slow servers.

#### The states of a member

Each member is in one state: waiting, replied, failed or dropped.

| A member that              | Becomes  | What the walk does with it                                              |
| -------------------------- | -------- | ----------------------------------------------------------------------- |
| sends a useful reply first | the read | The walk reads it, and drops the rest                                   |
| sends a reply of no use    | replied  | The group waits for the rest. Lame and crowded replies are of no use    |
| times out                  | failed   | Booked as a timeout of its address, as today                            |
| meets a local refusal      | failed   | Booked as local, with no charge to the server                           |
| waits at the read          | dropped  | Booked as `Iteration::lose` books the loser of a hedge today            |

- "Useful" is the rule of `Iteration::race` today: a reply that is not a failure code and that the
  walk can read. The group reads the first useful reply in the order of arrival.
- Where no member sends a useful reply, the walk goes on with the next address of the order that it
  did not ask, as it goes on after a failed exchange today.
- `Iteration::lose` charges a dropped member the queries of its `Sends` that left, and writes it in
  the path. The walk later meets the address of a member as asked, so it does not ask it again for
  the same question.
- A dropped member with no sample gets the grace of the race of two families: three times the time
  of the winner, and at least 10 ms. Where it replies in that time, it is measured. Where it does
  not, the wait is its sample, a failure. Take an IPv6 address with no sample, on a network that
  drops IPv6. It sinks after one group, and does not lead the next one.
- A zone is marked silent only where every member timed out. A local refusal is not silence.
- The group judges usefulness, as the hedge does today. DNSSEC validation judges the answer of the
  walk at its end, as it does with the hedge today. This design keeps that order and does not add a
  judgement of each member.

#### The bounds

A walk holds at most the larger of `recursion_parallel` and 2 sockets at once. A resolution can hold
more where a race of forwarders judges a candidate while its other exchange still runs, and the
chase of that candidate sends a chain question to a walk with a group (review RP10-P-003). Then the
other exchange holds one socket and the group holds three, so the resolution holds four. A group
whose budget refuses a member its socket goes on without it, and the refusal is local. The socket
budget stays the hard bound, as above, and pooled connections stay outside any resolution.
Background work sends no group (decision 305).

#### One engine for the hedge and the group (task 9b)

Task 9b moves the hedge and the race of two families into the engine that the group uses,
`iterate/group.rs`. It polls the members in the one task of the walk.

- Each poll polls the members that are out, in member order, and stops at the first useful end.
  So a member after it in that poll is not polled, and it sends no stream after TC and no retry
  without OPT. A member polled before it can advance one step first.
- At the end of its future, each member is stamped once. The age of the data of the reply read runs
  from that stamp, not from the end of a grace.
- Any end of the lead before the delayed second of a hedge starts is the read, and the second
  never starts.
- A member of the grace is polled through the grace, so it can still send its stream after TC. One
  deadline of the grace holds for the group: three times the time of the read, and at least 10 ms,
  from its end.
- A drop of the walk drops every member. A query taken and not sent goes back to the budget, and
  each socket goes back to the socket budget. The claim of a probe that `order_in` made stays, as
  in the single path. The group is never polled in a `select!` that drops it and polls it again.

Four corrections reach the walk with `recursion_parallel` 1 too (decision 456). Each has its own
test:

1. Where both halves of a hedge end in one poll, the lead is read. Before, `select!` picked one at
   random.
2. The arrival of the reply read is the end of its exchange, before any grace.
3. At the settlement of the hedge, a member that lost and ended is booked. Its reply marks the
   zone as heard. A reply that the rules refuse counts against the bound of refused replies, as the
   read path counts it: a reply of no use, one in another case, one with no echo of the client
   subnet, and a refusal of EDNS. A datagram with TC whose stream then failed is none (review
   9B-01). The first reply in another case that ended before the read is the one to escalate
   (review 9B-05). Before, the loop booked it only where it met its address again. The reply read
   is booked by the loop, once (review WG2-01).
4. A member that sent nothing is not held as asked. A datagram with TC and then no socket for the
   stream did ask, and keeps the mark that it replied (review WG2-02).

Task 9c corrects one more rule, older than the engine (review WG-13). Each member keeps whether the
deadline of the walk cut its wait short of a whole timeout, and `Iteration::lose` reads it. A
timeout of a cut wait says nothing about its server. Before, it was read as a silence, and three
such waits rested a server that answers. A deadline that falls on the end of a whole timeout leaves
the wait whole, for the lead as for the second (review 9C-01).

#### The group as built (task 9d2)

- `resolver::Parallel` is `One`, `Two` or `Three`, and `Iteration::with_parallel` sets it. Task 10
  maps `recursion_parallel` to it. With `One`, the walk is the walk of before, the hedge included.
- With `Two` or `Three`, the first exchange with a zone is a group, never a hedge. Its members are
  the first distinct addresses of the order, of servers whose address is known, that `admits` lets
  in (decision 455, Q1 (a)). Three addresses of one name server can be the three members.
- No group goes to a zone that can hear the subnet of a client. The members send no option.
  The hedge of `One` keeps its rule: no hedge for any query with a client subnet (decision 455, Q3
  (b)).
- No group goes on a turn of exploration. `ServerHealth::order_led` answers why its lead leads,
  from the same reading of the turn, and the explored lead goes alone, so it gets its sample
  (decision 455).
- At the send, `Iteration::admit` checks each member again, and takes the first query of each from
  the budget at once with `Budget::reserve` (task 9d1). Each `Sends` of a member holds one query of
  the guard. With fewer than two, the single path runs, and the drop of the guard gives back what
  it took.
- At the read, a member that did not yet send its query drops with nothing sent. It is not
  held as asked, and the budget gets its query back.
- A member with no sample, and the probe of an address whose rest ended, get the grace. A member
  with a sample that is still out at the read drops with no sample (decision 455, Q2 (a)).
- With `Two` or `Three`, a socket refusal marks its address, and the walk goes on (plan 1.9). A
  member that a refusal stopped before it sent anything, the lead that the walk read too, is no
  loser: `ask` keeps it in a queue, and asks it again alone before the next server. So a `break`
  out of a server, and a lead already passed, skip none of them. The loop passes such an address
  where it meets it later, and goes on to the next server where that retry heard a reply. A member
  that sent its datagram and was then refused the socket of its stream was asked, and stays
  marked, and so does an address whose escalation over TCP, after a reply in another case, is
  refused its socket (review WG-9D2F-001). A mark goes where its address gets a socket. At the end of the zone, a mark still set
  ends the walk with `NoSocketsLeft`. That is no failure of the network, so the zone is not marked
  failing (reviews WG-05, WG2-03, WG-9D2-001, WG-9D2-002, 9D2-A-001, 9D2-A-004). With `One`, a
  refusal ends the walk at once, as before.
- A group counts nothing in `dns_hedged_queries_total`.

### A bare denial (decision 300)

`denial_without_soa_ttl` in `server.toml`, 0 to 300 seconds, 0 by default. With a value above 0, a
bare denial stays in the cache for that long. With 0, the server keeps none, as
`02-forwarder-and-cache/03-negative-caching.md` says today.

RFC 2308 section 5 advises against keeping such an answer, because nothing says how long it is good
for. Some forwarders and some servers send one all the same. A client then asks again at each query,
and each one goes upstream. A short time that the operator sets is the trade-off.

The risk, which ADR-341 and `manual/configuration.md` state: two resolvers that keep bare denials
and ask each other can pass one back and forth. Each keeps it for a short time, but together they
can keep it alive with no end. The setting bounds how long this server keeps one denial. It does not
bound how long the denial lives among resolvers. An operator who forwards to a server that forwards
back sets 0.

#### What a bare denial is

- An NXDOMAIN, or a NOERROR with no record of the type asked, with no SOA in the authority section.
- Its answer section is empty. An alias chain with nothing at its end is not a bare denial: ADR-179
  chases it on the route of its target, as today.
- A referral, a NOERROR with NS records in the authority section, is not a denial, in either mode.
  An NXDOMAIN with the NS set of a zone above the name is the answer of type 4 of RFC 2308 section
  2.1, and it is a bare denial (review BT-P-003).

#### Its verdicts

A missing SOA is not a missing proof. `Chase::judge_denial` can judge the proof of a denial with no
SOA, and keeps the lifetime of the proof. The lifetime of a bare denial is the smallest of the
setting, `maximum_ttl` (decision 307), and the lifetime of its proof where it has one.

| Verdict                               | What the cache keeps                                        |
| ------------------------------------- | ----------------------------------------------------------- |
| Secure, with a proof                  | A bare denial, with the proof's lifetime in the smallest    |
| Insecure, with an opt-out proof       | A bare denial, with the proof's lifetime in the smallest    |
| Insecure with no proof                | A bare denial, for the smaller of the setting and `maximum_ttl` |
| Unchecked, on a route with no validation | A bare denial, for the smaller of the setting and `maximum_ttl` |
| Bogus                                 | A failure, for `failure_ttl`, as today                      |

`minimum_ttl` does not raise it, because the setting is the most it lives.

#### How the cache keeps it

- `core::Denial` holds its SOA as `Option<Record<'static>>`. `None` is a bare denial. The kinds of
  `tadoru_core::cached::Kind`, `NoRecords` and `NoName`, hold their SOA as an option too. Every
  reader of the SOA of a denial reads the option, and the answer of a bare denial has no SOA.
- The setting is a live limit of the cache, beside `minimum_ttl` and `maximum_ttl` in `TtlLimits`.
  The apply of a revision sets it, as it sets those two. A bare denial goes in through its own call,
  `Cache::insert_bare_denial`. With a limit of 0 it stores nothing.
- `Cache::deny` reads the limits before it takes the write lock of the shard. `insert_bare_denial`
  does not follow it: it reads the limit inside the write lock of the shard, and computes the
  lifetime there.
- A revision that lowers the setting or `maximum_ttl`, or sets the setting to 0, first publishes the
  new limits. Then it takes the write lock of each shard in turn and drops every bare denial of that
  shard. `maximum_ttl` counts too. The setting and `maximum_ttl` live in two atomics. A read
  between their two stores can pair the new setting with the old `maximum_ttl` (decision 575).
  Only one revision applies at a time, so the drop compares with the limits of the revision before.
  With the setting at 0 before and after, no bare denial is held, so the revision walks nothing.
- So an insert that read nothing yet, or that waits for the lock of a shard, reads the new limit
  once it holds the lock. A resolution that started under an older revision cannot store a bare
  denial past the setting that runs.
- It is never served stale. The stale window of `stale_ttl` does not reach it, so its lifetime stays
  the bound of how long this server serves it.
- A snapshot of the cache skips bare denials. So the format of the snapshot does not change, and
  `snapshot_decode` keeps its seeds. A restart loses them, which costs at most one query each.
- The browse of the cache (`GET /api/cache`) shows a bare denial with no SOA. The field that changes
  is `NameDenied.soa` of `api/src/cache.rs`, which becomes optional in the OpenAPI document.
  `CacheEntry.soa` is optional today.
- A bare denial counts in the memory of the cache as any denial. It has no SOA to box, so it is
  smaller.
- A positive answer that comes later for the same name replaces it, as it replaces a denial today.
- It goes in the part of the cache of its route (ADR-178), as any answer.

As built in task 11: `Denial::bare` makes a bare denial, and it takes no signature over an SOA,
because it has none. `Cache::deny` refuses a denial with no SOA and stores nothing, so the call of
task 12 is the only way one goes into the cache. `tadoru cache show` prints no SOA line for one.

As built in task 12: `TtlLimits::denial_without_soa` is the limit, 0 by default, and the binary sets
it to 0 until task 13 reads the setting. A `Ttl` takes 31 bits, so the limit has an atomic of its own
beside the word of `minimum` and `maximum`. `Cache::insert_bare_denial` takes a `NegativeAnswer` with
no SOA and does not read its `ttl`. Its lifetime is `kept_ttl` of the smaller of the limit and
`maximum_ttl`. So the lifetime of a proof and the 30 seconds of an Indeterminate state cap it too.
It reads the limits through `Cache::bare_ttl`, which takes the write guard of the shard. So no caller
can read them before the lock (review BD-001). The
one test of the stale window, `Cached::within`, gives a bare denial no window. Serving stale, the
sweep, the browse and the snapshot read it, so none of them keeps one past its lifetime. `Cache::peek`
and `Cache::claim` read the life and not the window, on purpose. For task 13: a refresh of a bare
denial goes through the same call, so it reads the limit under the lock too. The store of tailored
answers (ECS) keeps positive record sets alone. The pipeline sends the denial of a tailored reply to
this cache by the common path, beside `Cache::deny`. So the bare denial of an ECS reply takes the
common path too. Task 13 tests that path, with a revision to 0.

The answer to the client has no SOA, so it has no TTL of a denial on the wire. A client cannot read
how long this server keeps it.

As built in task 13 (decisions 587 and 589, reviews BT-P-001 to BT-P-006):

- The rule lives in `resolver::cacheable::is_bare`, which reads the reply of a forward and the reply
  of a walk alike, so the two modes cannot drift apart. `resolver` was not a crate of the task
  line, and Zeus granted it (decision 587). A NOERROR with an NS record is a referral. An NXDOMAIN
  can carry the NS set of a zone above the name, which is the answer of type 4 of RFC 2308 section
  2.1, and it is a bare denial. In the walk, each NS owner must also be at or above the zone asked,
  because the NS set of a cut below it is a delegation (review BT-A-004). A record of its authority
  section owned at or below the name says the name exists, so such a reply keeps nothing. An NSEC3
  and a signature over one are the exception: the owner of an NSEC3 is a hash, and a name can spell
  it (RFC 5155 section 7.2.8, review BT-C-001). An SOA of any owner or class keeps it from being
  bare: a wrong SOA is a suspect reply, and nothing of it is kept, as before.
- `cacheable` does not read the question of the reply. The client of a forward checks it
  (`case::read_reply`), and the walk checks it in `Step::read`.
- The reply of a walk drops an SOA that `Step::read` refused, and records that it left out. So the
  walk carries the shape of the reply that its server sent: `step::Denial::bare`, set from the
  same rule and read through `Denial::is_bare`, which also asks for no SOA, and `Walked::cacheable`,
  which the pipeline reads in place of `cacheable` of the reply. A denial that its server did not
  send bare keeps nothing (review BT-P-001).
- With no SOA, `Step::read` keeps the NSEC and NSEC3 sets owned inside the zone asked, so a signed
  bare denial of the walk keeps its proof and can be Secure (review BT-P-002).
- The pipeline sends a denial with an SOA to `Cache::deny` and one without to
  `Cache::insert_bare_denial`. The chase judges a bare denial as before. With validation on, a
  forward or a stub judges with `Speaker::Resolver`, so an unproved bare denial asks for the SOA
  of its name, to find its zone. Where that answer has no SOA either, the chase ends
  `Unresolvable`, and the client gets SERVFAIL with nothing kept, as before (decision 589 Q3). The
  walk from the root judges with the zone asked as its speaker, so an unproved bare denial of an
  unsigned zone is Insecure there and kept (review BT-A-003).
- The cache does not reuse a bare NXDOMAIN for the names below it (RFC 8020, decision 589 Q2):
  `Cache::denial` and the `denied_by` of the browse skip it, and the name itself reads it through
  `Cache::get`. A walk can still meet a live denial of a name above on its way down, and a proven
  span can still answer a name below. Those come from a reply, not from the entry.
- The binary sets the limit in `cache_policy`. The pipeline holds no copy of it.

### `tcp://` forwarders (decision 303)

A forwarder can be `tcp://192.0.2.1` or `tcp://192.0.2.1:5353`: plain DNS over TCP alone, with no
datagram first. Its port is 53 by default. It serves a network that blocks UDP to a forwarder.

- `tadoru_core::Forwarder` gains `Tcp(SocketAddr)`, read by the reader of an entry, which
  `11-console-parity/03-dns-client.md` task 3 moves into `core`. A plain entry with no scheme keeps
  its meaning: UDP, with TCP for an answer that does not fit.
- The checks of a plain entry hold: no wildcard address, no port 0, and no listener of this node.
- The connection is reused, as RFC 7766 section 6.2.1 asks. Today `UpstreamClient::query_tcp` opens
  a connection for each query, because TCP is the path of a long answer there. That path stays as it
  is.
- A `tcp://` upstream gets a `Pool<StreamConnection>`, in the `Streams` of `resolver/src/dot.rs`, keyed by the
  protocol and the address, so a `tcp://` connection and a DoT connection to one address are two
  keys. It shares two parts with the DoT connection: the length of two octets in front of each
  message, and the table of pending queries. A plain TCP connect takes the place of the TLS
  handshake.
- Several queries can wait on one connection at once, each with its own ID. A reply is matched to
  its query by the ID and the question.
- A query that its resolution drops after its write stays in the table until its reply comes or the
  connection closes, and its late reply is read and thrown away. An entry that `Race::settle` drops
  does not count toward `DRAIN_AT` before its deadline, as on DoT (see "A loser on a shared
  connection").
- A connection that the server closes, or that breaks in the middle of a write, fails each query
  whose frame the writer took on it, except where the connection had answered a query before that query took
  its ID. Such a query goes once more on a new connection, within the allowance of its address. A
  query that finds the connection closed before the writer took its frame moves to a new connection once. An
  idle connection closes after the idle time of the pool.
- An upstream over TCP is one entry of the latency table, under the protocol `tcp`, which
  `UpstreamProtocol::Tcp` names today.
- A `tcp://` entry counts as one address of the 8 of the list.

#### As built (task 14)

Task 14 landed as three commits, after the plan pass of decision 594.

- **The shared connection.** The connection of DoT is `StreamConnection` in `resolver/src/dot.rs`,
  over any stream, and its loop is `Streams::ask`, which takes the protocol, the step of its first
  query and the function that opens a connection. DoT and `tcp://` share both. A plain TCP connect
  in `resolver/src/tcp.rs` takes the place of the TLS handshake. The gauge
  `dns_upstream_connections_open` names each connection by its protocol, so `tcp` counts a
  `tcp://` connection.
- **The match of an answer (reviews TF-P-001 and TF-C-001, decision 599).** The reader hands a
  frame to the query of its ID only once the writer took the frame of that query, and only where
  the frame is a reply to it: QR set, the opcode QUERY, one question that is its question (the
  name without regard to case, the type and the class), and records that parse. A reply to
  another question is dropped, and the query keeps its ID and its wait. A frame under the ID of a
  written query that is no reply to it closes the connection, and the queries on it fail at once
  under the rule of the resend. So no ID is free while its reply can still come, as section 6.2.1
  asks. RFC 7766 section 7 matches a reply with no question by its ID alone. Here such a frame
  closes the connection, because it cannot show which question it answers. A FORMERR or NOTIMP
  without a question then fails its attempt at once rather than at its timeout. DoT has the same
  rules. The match does not authenticate a plain TCP peer: anybody on the path can write a frame
  that passes it, as over UDP.
- **The resend (review TF-P-010).** A query reads whether the connection answered before as it
  takes its ID (`served`). Where the connection then breaks with its frame out, the query goes once
  more on a new connection only where `served` was set. Of two queries that got into a new
  connection together, the one whose answer did not come before the break fails, though the other
  was answered. RFC 7766 section 6.2.4 asks a client to retry the queries that a closed connection
  left unanswered, and leaves the way to the client.
- **Which query uses the pool.** `Upstream::tcp` makes addresses that `UpstreamAddress::reused`
  marks, and the `Tcp` arm of the client sends those to the pool, with the case sequence and the
  retry without the OPT record. The stream after a truncated datagram, the case sequence of a UDP
  forwarder and every TCP query of the walk keep a connection for each query. So RFC 7766 is
  `partial` in the index: section 6.2.1 says a client SHOULD reuse a connection, and those paths do
  not.
- **A pool for each client (decision 594, Q1).** The pool lives in each `UpstreamClient`, and its
  clones share it, so the ordinary list and each `[[forward]]` of a revision share one connection
  for each address. A builder that changes the outbound rules or the budget gives the client a new
  pool. The binary builds a new client for each revision, so each revision opens its own
  connections, and those of the old revision close once its last query ends. In that overlap both
  hold sockets of the one budget, so a query can find no socket where the budget is full. A
  `tcp://` entry needs no trust store.
- **A drain with a query on it (review TF-P-003).** A connection that holds 16 abandoned entries
  and a query that still waits refuses a new query, and the pool forgets it. Its socket stays held
  until that query leaves, so the move opens a new connection where the budget has a place, and
  fails with `NoSocketsLeft` where it has none. That refusal does not mark the key down. A connection that drained
  with no query on it is closed, and the move waits for its socket.
- **The form.** `tadoru_core::Forwarder::Tcp` reads `tcp://` and an IP address with an optional
  port, 53 by default, and writes it back with its port. Text after `tcp://` that is not such an
  address is `TcpNotAnAddress`, whose text names no part of the entry. The refusal of another
  scheme names `tcp` beside the encrypted schemes. The DNS client takes `tcp://` and an address as
  a plain target over TCP (decision 594, Q2), and `tcp://` with a name is refused until task 21.
- **Not done here.** No route of the DNS client exists yet, so no manual page lists its forms; the
  task that writes that page lists `tcp://` and an address. Task 21 adds the named `tcp://` form.

### DoH over HTTP/3 (decision 297)

A forwarder can be `h3://dns.example/dns-query (192.0.2.1)`: DoH over HTTP/3, on port 443 by
default. The entry takes the form of an `https://` entry, with the name of the certificate, the path
and the addresses in parentheses. The request goes to the URI `https://dns.example/dns-query`, with
the name of the entry as its authority.

- `tadoru_core::Encryption` gains `Http3 { path }`, with the scheme `h3`. `UpstreamProtocol` gains
  `Http3`, with the label `h3`.
- `resolver` gains a client of HTTP/3 with `h3`, which the workspace holds already for the listener
  of `server`, on a glue of its own over quinn in place of `h3-quinn` (ADR-360, decision 660). ADR-001
  names `h3` among the crates of HTTP.
- `https://` keeps HTTP/2 alone. A server that answers both is two entries, and the latency table
  measures each.
- An `h3://` upstream never falls back to HTTP/2 or to plain DNS. Where the QUIC handshake fails,
  the attempt fails, as for DoQ (`08-encrypted-transports/04-encrypted-forwarders.md`, "No fallback
  to plain text").

#### The endpoint and the connection

- DoQ and HTTP/3 share the QUIC endpoint and its socket of the budget. Each connection opens with
  the client configuration of its own protocol.
- The configuration of DoQ stays as it is: the ALPN `doq`, and no stream that the peer can open.
- An HTTP/3 upstream gets a `Pool<H3Connection>`, apart from the pool of DoQ. The key holds the
  protocol, so a DoQ and an HTTP/3 connection to one address are two keys.
- Each connection has one driver task of `h3`, which reads the control stream and the QPACK streams.
  The driver lives as long as the connection in the pool. When the pool drops the connection, at
  idle or when its upstream leaves the configuration, the driver ends with it.
- The framing of DoQ and its rules of cancellation stay apart from those of HTTP/3.
- As built in task 22: a QUIC handshake that this client refuses with TLS alert 51
  (`decrypt_error`) fails as `certificate`, with the reason "another certificate failure". A QUIC
  close carries only the alert, so the reason cannot be finer. In rustls 0.23.46, the client sends
  alert 51 for these refusals:
  - a signature of the chain that does not check (`BadSignature`), such as a root with the name of
    the issuer that did not sign the certificate;
  - a signature algorithm of the chain that the client does not take
    (`UnsupportedSignatureAlgorithm`, `UnsupportedSignatureAlgorithmContext`), or one that does not
    fit the key of the issuer (`UnsupportedSignatureAlgorithmForPublicKeyContext`);
  - a signature of the handshake (CertificateVerify) that does not check under the key of the
    certificate, or whose scheme does not fit that key;
  - a server Finished that does not check. This one is no fault of the certificate, but it reads as
    one, because the alert is all that quinn reports. Only a broken server sends one, because the
    packets of the handshake already decrypted under the same keys.

  The same refusals over TLS 1.2 send alert 51 too, but QUIC carries TLS 1.3 alone. A scheme of the
  handshake that the client did not offer sends alert 47 (`illegal_parameter`), and it stays
  `handshake`.

The client configuration of HTTP/3 names each bound:

| Value                                     | Bound                                                         |
| ----------------------------------------- | ------------------------------------------------------------- |
| ALPN                                      | `h3`                                                          |
| Unidirectional streams that the peer opens | 3: the control stream and the two QPACK streams (RFC 9114 section 6.2) |
| Bidirectional streams that the peer opens | 0                                                             |
| QPACK dynamic table                       | Capacity 0 and no blocked stream, so the static table alone   |
| Header section of a response              | At most 16 KiB, decoded                                       |
| Receive window of one stream              | 128 KiB, which holds a body of 65535 bytes and its headers    |
| Receive window of the connection          | 1 MiB                                                         |
| Idle timeout                              | `IDLE_LIMIT` of the pool, 30 seconds, with no keep-alive, as DoQ |

A GOAWAY from the server ends new requests on that connection. A request below the stream ID of the
GOAWAY goes on to its answer. A request at or above it was not processed (RFC 9114 section 5.2). It
fails its attempt where the server resets it or closes the connection, and otherwise at its
deadline, because `h3` 0.0.8 does not give a client the ID of a GOAWAY (decision 660). No new
request starts after the GOAWAY, and the scheduler moves on as it does after a failed attempt. The
next query opens a new connection.

#### The request and the answer

The rules of DoH today (`resolver/src/doh.rs`) hold, word for word:

- `POST`, with `content-type` and `accept` of `application/dns-message`, and an ID of 0.
- The status must be 2xx (RFC 8484 section 4.2.1, decision 659), and the media type
  `application/dns-message`, with or without a parameter.
- The body is at most 65535 bytes. A longer body fails the attempt, and the client stops reading it.
- The `Age` header comes off the lifetimes of the answer.
- The answer passes the checks of a TCP answer.

Two rules are new for HTTP/3:

- The decoded header section of a response is at most 16 KiB, as the table above says.
- A query that its resolution drops resets its request stream, so the server stops its work.

As built in task 16 (decision 626): `Forwarder::parse` reads `h3://` by every rule of an `https://`
entry, in the same order, with port 443 by default. Port 53 is taken, as for `https://`. An entry
that passes every rule is refused last, with `ForwarderError::Http3NotYet`: "asks over HTTP/3,
which this version of Tadoru does not send. If the resolver supports HTTP/2, replace the h3://
prefix with https://". The DNS client reads an `h3://` target as its `https://` twin, in both
forms, with every check of a target, and refuses it last. So an address where the name goes and a
name under `onion` keep their refusals, with the scheme `h3` in the example of the first, and a
path with parentheses reads as a path. The transport of the request is not compared, because no
transport names HTTP/3 yet. `Encryption::Http3` comes with task 17, with the client that its
matches need, and `Transport::Http3` with task 21 (decisions 626 and 629). `BadScheme` keeps its
words, so the refusal of every other scheme stays as it was.

#### As built (task 17)

Task 17 landed as four commits, after the plan pass of decision 659 and the decisions of 660.

- **17a.** `Encrypted` owns the QUIC endpoint and gives it to DoQ and to HTTP/3, and sets the rules
  of both pools under its one lock. `doh::head` holds the rules of the head of an answer, which DoH
  on HTTP/2 and on HTTP/3 share: a 2xx status, the media type and the `Age`. `UpstreamProtocol::ALL`
  sizes every count of transports, in the allowance, `Used` and `Sends` (review H3C-P-006).
- **17b, the glue (ADR-360).** `h3` stays the library of HTTP/3 and quinn the library of QUIC, and
  `resolver` runs `h3` on `resolver/src/http3_quic.rs` in place of `h3-quinn`. A read polls its
  stream in place, so a stop of a read that waits cannot panic (H3C-P-001). A request stream hands
  at most 128 KiB to `h3`, and a stream of the peer 16 KiB in its life, so a frame that `h3` buffers
  whole has a bound, on the control stream too (H3C-P-003). A request stream that drops before its
  end resets its send side and stops its receive side with `H3_REQUEST_CANCELLED`, also while its
  HEADERS leave (H3C-P-002). A request stream past its bound stops with `H3_EXCESSIVE_LOAD`, and a
  stream of the peer does not, because RFC 9114 section 6.2.1 keeps a receiver from asking the
  sender to close the control stream (review H3C-A-008). The client sends no grease: `h3` 0.0.8
  drops a frame of the control stream while its grease stream waits for credit, and a GOAWAY would
  be lost. `resolver` turns on the feature of `h3` for such glue, which shows `is_closing`, and the
  `h3` of `server` takes the feature too.
- **17c, the client (`resolver/src/http3.rs`).** `UpstreamProtocol::Http3` has the label `h3` on
  every metric of an upstream and in the path of a query. Each connection has one driver, which
  holds no handle of the connection and ends with it. A query counts as sent once its stream opens,
  also where a cancel follows. The trailers are read always, under the deadline of the query, so
  their header section keeps its bound and the stream must end after them (H3C-P-004). A query that
  waits for the credit of a stream when the GOAWAY comes drops its open and moves once to a new
  connection (H3C-P-005). The GOAWAY goes first in that race, so a credit that comes with it opens
  nothing (review H3C-X-001), and each poll of the start reads the flag of `h3` first, which `h3`
  sets before the driver tells the watch (H3C-K-001). Any error of the start of a request before its
  stream opens is `Closed` and moves once, and the client reads the flag of `h3` beside the watch of
  the driver, which `h3` sets first (reviews H3C-X-002, H3C-A-002). A stream past its bound of
  octets fails as `protocol`, with no resend (review H3C-A-001). A reset or a rejection by the
  server, a fault of HTTP/3, and a break of a connection that was going away fail the attempt with
  no resend (decision 659, Q3). A break of a connection that answered before goes once more, as on
  DoH. `UpstreamError::Protocol` names its protocol, so its line reads "broke HTTP/3" or "broke DNS
  over QUIC".
- **17d, the forms.** `Encryption::Http3 { path }` has the scheme `h3`, port 443, and the path in
  its written form. `ForwarderError::Http3NotYet` is gone: `forwarders` and the `to` of a
  `[[forward]]` take `h3://`, `Upstream::of` (now `Upstream::routed`) makes an upstream of
  HTTP/3, and `no_forward_points_here` checks an `h3://` entry against `listen` and
  `http3_listen`. `BadScheme` and the refusal of a path on `tls` or `quic` name `h3`. `Encryption::path` feeds the `(` that
  `by_proxy` refuses and the path that `Display` writes (review H3-A-002).
- **The DNS client (decision 659, Q1 and Q5).** Its types hold no HTTP/3: `ClientEncryption` (TLS,
  HTTPS, QUIC) in `ClientTransport` and in `ClientProtocol`, and `ClientEntry`, an encrypted entry
  that `ClientEntry::try_from` alone makes, in `ClientTarget::Encrypted`. So a target that code
  builds by hand meets `ClientTargetError::Http3NotYet` there, before any `Transport`, and every map
  to a `Transport` is total (review H3-K-001). `ask` needs no path of refusal: no `ClientServer` can
  hold HTTP/3. The text keeps the order of task 16, with the words "asks over HTTP/3, which the DNS
  client does not send yet. If the resolver supports HTTP/2, replace the h3:// prefix with
  https://". No type of a target has `Deserialize`, and a test of `api` holds that. `shown` of `api`
  shows the scheme and host of an `h3://` target. `QueryStepProtocol` takes `h3`.
- **Departures.** A request above a GOAWAY that the server neither resets nor closes fails at its
  deadline (decision 660). A server that sends many unknown frames on its control stream passes the
  bound of 16 KiB and pays a new handshake. The catalog of forwarders lists no `h3://` entry, and
  its test reads one as of no transport of the catalog, until task 21 adds `Transport::Http3`. RFC
  9114 stays `partial`: no 0-RTT, no dynamic table of QPACK, and the DNS client waits for task 21.
  No proxy carries a forwarder yet. Task 14 of `08-outbound-proxy.md`, still open, is to refuse
  `h3://` through a proxy with its refusal of QUIC, as its text says.

#### As built (task 21)

Task 21 lands as four commits, after the plan pass of decision 679 and the reviews of decision 685.

- **21a, the label.** `Transport::Http3` has the label `h3`, is encrypted and no datagram.
  `Transport::is_http` holds for `Https` and `Http3`, and every rule of DoH reads it, so a new
  transport cannot pass a rule of DoH quietly: the refusal of an update in `pipeline` `update.rs`
  and again in the applier of `config` (ADR-071), and the oracle of the fuzz target `pipeline`.
  The server gives a query over HTTP/3 `Protocol::Http3.transport()`, which is `Http3`, so the
  query log, every metric with a `transport` label and `dns_forged_peers_total` name it `h3`.
  `doh.sock` and the TCP listener of DoH stay `https`. ADR-362 records the reversal of the choice
  of `08-encrypted-transports/03-doq.md`. HTTP/3 reads `encrypted_recursion`, pads to
  the message limit, and has the bar of the rate limits that every stream has.
- **21a, the store.** Migration 19 of the query log adds `stats_hourly.h3`, nullable, and
  `stats_kept.h3`, `NOT NULL DEFAULT 0`. A bucket that a build of 18 folded holds NULL and reads
  `h3: 0`, with its HTTP/3 in `https`, until a new row of its hour rebuilds it. The redaction of
  `client` copies `COALESCE(h3, 0)`, so such an hour does not fail the `NOT NULL`. The rewrite
  knows version 19 (`TELEMETRY_NEWEST`). Rows are not rewritten: an old row over HTTP/3 keeps
  `https`, because nothing tells it from one over HTTP/2.
- **21a, the API.** `QueryTransport`, `ForwarderTransport` and `DnsClientTransport` take `Http3`,
  written `h3` by a `rename`, since `rename_all` makes `http3` of it. `HourTransports` has the
  required field `h3`, 0 for an hour of an older build. A test holds the words of the two enums of
  the document to `Transport::label`. The catalog of forwarders reads an `h3://` entry as of
  `Http3`, and lists none.
- **21a, the fuzz target.** `pipeline::fuzz_control` reads the first control byte for the target
  and for the replay of its regressions alike: below 250 as before, and 250 to 255 as `Http3`, with
  the quotient from 0, so every saved input keeps its meaning. The seeds `h3-update-add`,
  `h3-update-add-frozen` and `h3-update-stranger` send an update that the policy lets in, the
  same to a frozen zone, and one from a stranger: each is REFUSED.
- **21b1.** `ClientEncryption` gains `Http3`, and `ClientEncryption::from` and `ClientEntry::from`
  take every entry, so every map to a `Transport` stays total. The DoQ attempt gives its endpoint to
  `open_endpoint`, which the two share, with no change of behavior. Until 21b2, `ask` answered a
  target of HTTP/3 that code built with `Unsent::NotHttp3`.
- **21b2, the attempt (`resolver/src/dns_client/h3.rs`).** One endpoint, one connection and one
  request for each attempt, as for DoQ, on the glue and the bounds of task 17, which it does not
  change. The gate reads `h3`, the query goes with ID 0 and the block padding of an encrypted
  transport, and the head and the body keep the rules of DoH on HTTP/2 in the DNS client: 200
  alone, the media type, 65535 octets, and the `Age`. Until the request stream holds credit, its
  open races the driver and reads the flag of `h3` before each poll, so a GOAWAY that comes while
  the stream waits for credit opens nothing and ends the attempt `unreachable` (review CH-P-002).
  Once the stream is open, the mark `Opened` of the glue turns the race off: its HEADERS go on under
  the deadline, below the ID of a GOAWAY (review CH-X-004). The driver tells the attempt the error
  that ended the connection, so an end before the open maps as every other error (review
  CH-X-003). A rule of HTTP/3 broken or a bound passed is `malformed` with `Broken::Http3` and a
  fixed reason; a reset, a rejection, a GOAWAY and a close are `unreachable`; a timeout of quinn is
  a timeout, and an alert of TLS is `tls` (decision 679, Q3). The close of the attempt holds the
  handle of `h3` until the stop of a request that opened and whose response did not end leaves, at
  a cancel, at the deadline or at a refusal, within one round trip of 1 to 50 ms, counted from the
  stops sent before the open, then closes the connection and the endpoint with `H3_NO_ERROR` in a
  task of its own (reviews CH-P-001, CH-X-001, CH-X-002). The read of the trailers waits where a
  server sends the whole trailers and holds back the end of the stream, and a cancel there waits
  for its stop too (review CH-Y-001). The body
  and the trailers are read under `http3_cut::guard` of task 26: a DATA frame that the end of the
  stream cut in a later read is `malformed` with the reason of the guard, and the connection closes
  with `H3_FRAME_ERROR` (decision 685, review CH-A-001).
- **21c, the forms.** `ClientTarget::parse` reads `h3://` in both forms by the rules of `https://`,
  with no branch of its own, so the transport of the request is compared: `h3://` with `https` is
  `SchemeDisagrees`. `ClientTargetError::Http3NotYet` is gone. `HttpsWithoutUrl` is
  `WithoutUrl { scheme }`, for a host name with no scheme and the transport `https` or `h3`.
  `tcp://` and a host name is a named target over TCP alone, port 53 by default, with the rules of a
  plain host name; a list of addresses after it keeps `TcpNotAnAddress`. The request reads the word
  `h3`, and `shown` shows the scheme and the host of a `tcp://` text too. The HTTP/3 listener of the
  binary leases `h3`, so the rule of the target passes an attempt over `h3` to it on loopback, and
  an answered attempt over HTTP/3 shows the status 200. The route, `tadoru dig`, the page of the DNS
  client and their public tests stay in tasks 15 to 19 of `03-dns-client.md`, which name the forms
  and the transport (decision 679). RFC 9114 stays `partial`: no 0-RTT and no table of QPACK.
- **The console.** The task of the console that follows 21a shows `h3` as its own category in the
  overview, the hourly chart and the query log, maps `http3_listen` to `h3`, says that an hour
  before the upgrade counts HTTP/3 in `https`, regenerates its types and its fixture, and tests a
  sum of old and new hours. Until it lands, the console puts `h3` under "other" (decision 679).

### A fixed network for EDNS Client Subnet (decision 301)

`ecs_network` in `server.toml`, up to two prefixes, one of each family, such as
`["198.51.100.0/24", "2001:db8:5::/48"]`. It is empty by default. The examples use documentation
prefixes, which the check refuses in a real file, and the manual says so.

The use is a server whose walk leaves through a network that is not the network of its clients: a
tunnel, a hosted network, a provider of a second line. With no option, an authoritative server
answers for the address that it sees, which is the address of the tunnel. The fixed network tells it
the network of the clients.

#### Precedence

The fixed network takes the place of the address of the client, and of nothing else. The rules of
`05-recursive-resolver/08-ecs.md` decide first:

| The client's option                  | What goes out                                                   |
| ------------------------------------ | --------------------------------------------------------------- |
| None                                 | The prefix of the family of the client, where `ecs_network` names one |
| Ignored, of an untrusted client      | Nothing, as today, whatever its SOURCE                           |
| Trusted, with a SOURCE of 0          | Nothing, as today                                               |
| Trusted, with a subnet               | The subnet, by the rules of today                               |

- A client of a family that `ecs_network` does not name sends as today.
- The bits sent are the smaller of the length of the prefix and the bits of `ecs_send`. A prefix
  longer than `ecs_send` is refused, so the file never names a length that is not sent.
- The other rules hold: never to the root, a top-level domain, a public suffix or a zone of
  `ecs_exclude`, and the probe of a server that does not return the option.
- Only the walk sends the option, as today. A forwarder gets none.

#### One identity

The network that goes out is the network that the cache reads by. Today `Deciding::asker` gives the
address of the client to the lookup of the network-aware cache, and the walk sends the same.

- `Deciding::asker` gives the fixed prefix in place of the address of the client, where the table
  above says the prefix goes out. So the lookup, the store, the flight of one question, the refresh
  and the hold of a failure all read the one asker.
- Every client of the family then shares one key of the cache.
- `AnswerIdentity` holds the fixed network only where `ecs_network` is set (decision 306). So with
  today's settings the bytes of the identity are the bytes of today, `FORM` stays 6, and a snapshot
  of the build before reads back. A test holds the bytes.
- A revision that sets or changes `ecs_network` changes the identity, as a change of `ecs_send` does
  today. A snapshot made under another network does not read back, and the cache starts without it.

#### The checks

- A prefix must route on the internet (`tadoru_core::destination::routes_publicly`). A private, a
  shared or a documentation prefix is refused, because an authoritative server ignores it.
- `ecs_network` with `ecs_send` off is refused, because it sends nothing.
- Two prefixes of one family are refused.

#### The departure from section 10

RFC 7871 section 10 tells a resolver behind NAT not to send its external address. `ecs_network` is a
network that an operator declares, and it can be the external network of the house. ADR-341 records
the departure. The manual states the cost of privacy: each authoritative server that the walk asks
outside `ecs_exclude` learns the declared network. Where the walk leaves through a tunnel, the
authoritative server sees that network only through the option. RFC 7871 stays `partial` in the
index.

#### As built (task 18, decision 593)

- `tadoru_core::DeclaredNetwork` holds at most one network of each family, so two of one family
  cannot be held. `SubnetPolicy::with_network` sets it, and `SubnetPolicy::network` reads it. The
  binary sets it from `config::Server::ecs_network` in `build_settings`. A client written as
  `::ffff:a.b.c.d` takes the IPv4 network.
- `inbound_subnet` reads a query with no option as `Subnet::Declared`, where the policy declares a
  network of the family of the client and `ecs_send` is on. The option is built there once, cut to
  the bits of `ecs_send`. `outbound_subnet` sends it under the rules of a trusted option, and
  `Deciding::asker` reads the store by it, with its SOURCE. The answer to the client carries no
  option.
- The declared network is a SOURCE that the operator chose, not the most that this server caches.
  `bits_for` stays what `ecs_send` says. So a declared `/20` with `24/56` stores a reply of SCOPE 24
  for that exact SOURCE, every client of the family reads it, and its refresh carries the `/20`.
  A trusted `/24` inside the `/20` asks with its 24 bits (review EN-P-004).
- After a miss in the store, a declared client reads the plain cache, as a public client does. A
  plain answer came from a query with no option, and an authoritative server adds no option that
  nobody asked for (RFC 7871 section 7.2.1), so such an answer can be placed for the address that
  the walk leaves from. The manual says so. A tailored answer of the network wins over it (review
  EN-P-005, decision 593 Q3).
- `AnswerIdentity` writes the slot of the bits as `2`, the bits, and each network, IPv4 first,
  where a network is declared, and as before where none is. A network with `ecs_send` off is not
  in the identity, because it sends nothing.
- The check of routing reads the network address with `routes_publicly`, so `172.0.0.0/8` passes
  and `172.16.0.0/12` does not (decision 593 Q2). `routes_publicly` now holds the IANA IPv4 and
  IPv6 Special-Purpose Address Registries as updated on 2025-10-09, both read on 2026-11-14: it
  refuses each entry whose Globally Reachable is False, and takes the entries inside them that are
  True, such as `192.0.0.9`, `2001:3::/32` and `2001:4:112::/48`, with Teredo (`2001::/32`). It
  still refuses multicast and `fec0::/10` (RFC 3879) as well (reviews EN-C-001 and EN-C2-001,
  decision 604). Only the client subnet option reads it, so a client's own address or a trusted
  subnet in a refused range no longer goes out either. Two addresses that it refused before now
  route: `192.0.0.9` and `192.0.0.10`, the anycast addresses of PCP and TURN. A network with bits set past its length is
  refused with the network meant (review EN-P-006). Each refusal names `ecs_network`, also the two
  that `ecs_send` causes, because the console sends only the keys that changed and shows the
  refusal on that field.

### The catalog of public forwarders (decision 304)

`GET /api/forwarders/catalog` gives the public resolvers that the console offers in "Add a public
forwarder". The table is built into the server, in `config::catalog::FORWARDERS`, beside the
`BLOCKLISTS` of feature 02, so the route fetches nothing. A release changes it.

#### A service profile

One operator can run several services, with different filters and policies. So an entry is a service
profile, not an operator. Each `ForwarderProfile` holds:

| Field        | Holds                                                                       |
| ------------ | --------------------------------------------------------------------------- |
| `id`         | A name of the profile, unique in the table, such as `quad9-secure`          |
| `operator`   | Who runs it                                                                 |
| `service`    | The name of the service, from its operator's page: its label, after the heading of the product where the page puts the label under one, as in `1.1.1.1 for Families, Block malware` |
| `filters`    | What it refuses to answer: a set of `malware`, `adult` and `ads`. Empty is none |
| `dnssec`     | `yes`, `no` or `unknown`: whether it does DNSSEC validation                 |
| `ecs`        | `yes`, `no` or `unknown`: whether it sends EDNS Client Subnet onward        |
| `entries`    | For each transport that it offers, the list of entries of `forwarders` that reaches it. A plain or `tcp://` service with several addresses has one entry for each, such as `9.9.9.9:53` and `149.112.112.112:53`, each written as the server shows a plain entry. An encrypted one has one entry with its addresses, such as `tls://dns.quad9.net (9.9.9.9, 149.112.112.112)` |
| `privacy`    | The page of its privacy policy, `https`                                     |
| `homepage`   | The page of the service, `https`                                            |
| `as_of`      | The date of the read of the evidence, as `YYYY-MM-DD`                       |
| `in_use`     | The transports whose entry the running revision holds already               |

`unknown` is a value of its own. Where the evidence does not say, the profile says `unknown`, not
`no`.

The console fills the `forwarders` field with the list of entries of the transport that the person
picks, and saves it through the review list. The same picker fills the `to` of a `[[forward]]`.

#### The evidence

A test cannot prove what an operator filters, or what its policy keeps. So the task that writes the
table records the evidence of each profile in a comment above it:

- the page of the policy, and the page of the addresses and the names
- a page for each value of `filters`, `dnssec` and `ecs` that is not `unknown`
- the date of the read, which is `as_of`

The review of that task reads each page. A test `catalog_forwarders_answer` in `tadoru`, kept out of
`cargo test` by `#[ignore]`, asks each entry one question over its transport. The nightly job
`extended-checks.yml` runs it beside `catalog_lists_answer` of feature 02. That shows that an
entry answers, and nothing about its policy.

#### The rules that a test holds

- Each entry reads through the reader of an entry of `forwarders`, and passes its checks.
- Each entry equals the shown form of its parsed value (`Forwarder` displayed), so the console that
  compares texts finds a service that is in use (task 25).
- The ids are unique. Each page is `https`, and `as_of` is a real date.
- No text of the table holds the name of a rival product that the maintainer named, in any field or
  in a comment of the evidence. A service whose name is such a name stays out of the table.
- At most 60 profiles, at most 6 transports for each, and at most 4 entries for each transport.
- Each text field is at most 200 bytes.
- The response of the route, with every `in_use`, is at most 64 KiB.

#### As built (task 19)

- `config::catalog::FORWARDERS` holds 14 profiles of five operators, read on 2026-11-15: three of
  Cloudflare, one of Google, three of Quad9, four of DNS4EU, which Whalebone runs, and three of the
  free resolvers of Control D. Each of the first eleven offers plain DNS, DoT and DoH. No profile
  lists `tcp://`, because no page that was read names DNS over TCP alone as a transport of the
  service. `h3://` waits for task 17.
- The three profiles of Control D list plain entries alone. Its page gives a host name for its
  encrypted service and no address of it, and an encrypted entry needs its addresses (review
  FC-A-002). So no profile offers DoQ, and the DoQ line of the example of encrypted forwarders in
  `manual/configuration.md` is gone: no service of the table publishes the addresses of its DoQ.
- A transport is a `tadoru_core::Transport`. A plain entry is `udp`, and it falls back to TCP for an
  answer cut short. `TransportEntries` holds the entries of one transport. When task 21 adds
  `Transport::Http3`, a profile can list `h3://` entries.
- Where the pages do not say a value, or two pages of one operator say two things, the profile says
  `unknown`. Quad9 shows the second case. Its page of addresses says that every address validates
  DNSSEC, and its FAQ says that two of its three services do. So `quad9-unsecured` says `unknown`.
- The test holds more than the rules above. Each entry is of the transport that it is listed under,
  and an encrypted transport lists one entry. No entry reaches the destination of another entry of
  the table, by the sameness of `in_use`, so a list that is in use names one profile. An id is
  lower-case letters and digits, with a hyphen only between them. The operator and the service are
  not empty, and each filter is listed once. The bound of the response waits for the route of task
  20.
- The table keeps each entry on one line, with `#[rustfmt::skip]`, so that a reader can hold each
  entry against its page. Without it, rustfmt puts each address of a plain list on a line of its
  own, and the table is about twice as long.
- Two services stay out. The page of the free encrypted service of Mullvad says that it ended on
  2026-11-02. The page of DoH of OpenDNS refused the read, and its other pages do not say which
  filters each of its services applies.

#### `in_use`

The route reads one running revision. A transport of a profile is in use where one list of the
revision holds each of its entries: `forwarders`, or the `to` of one `[[forward]]`. Two entries are
the same where the reader parses them to the same transport, name, port, path and set of addresses.
The order of the entries, and of the addresses of an entry, does not count. A part of the list is
not in use, because it is not what the console offers.

#### The route

`GET /api/forwarders/catalog`. Any role of a session or a token, `200` with the list. `401` and
`429` as on every route. No entity tag: the table changes only with a release, and `in_use` with the
revision. The path names the setting that the catalog fills, as `/api/blocking/catalog` names its
file.

#### As built (task 20)

- `crates/api/src/forwarder_catalog.rs` holds the route. The answer is an array with one object for
  each profile of `FORWARDERS`, in the order of the table. A field is a field of the profile, in the
  words of the table above, and `entries` is an array of `{transport, entries}`, one for each
  transport that the profile offers. `in_use` is an array of transport words, in the order of
  `entries`, and empty where nothing is in use. The words are `udp`, `tcp`, `tls`, `https` and
  `quic`, and `h3` since task 21, which no entry of the catalog has yet.
- The route reads `forwarders` and the `to` of each `[[forward]]` of the running snapshot as the
  lists, reads each entry of the catalog with `Forwarder::parse`, and compares destinations: the
  transport, the name, the port, the path and the sorted set of addresses. It is the sameness that
  the test of `config::catalog` holds for the table.
- The guard row has no socket, as the catalog of lists: no command of the command line reads it. An
  `In use` transport spread over two lists is not in use.
- The test `catalog_forwarders_answer` is `tadoru/tests/catalog_forwarders_answer.rs`. It asks
  `example.com` of each address of each entry through the DNS client of feature 03 (`Gate::Local`),
  and each address is a result of its own: every IPv4 address must answer, and every IPv6 address
  must answer where any IPv6 address of the run did, or else the IPv6 addresses are listed as
  skipped in the output. `extended-checks.yml` runs it as the job `forwarders`, on the daily
  schedule and in the suite `forwarders` of a manual run, with its own 30 minutes. The test needs
  the network, and it has not run in the build of this task.

### The routes and settings of this feature

| Method and path                     | Role      | What changes                                                | Console page                      |
| ----------------------------------- | --------- | ----------------------------------------------------------- | --------------------------------- |
| `GET /api/forwarders/catalog`       | Any role  | New: the public forwarders                                  | DNS, the forwarders field         |
| `GET /api/cache`                    | As today  | `NameDenied.soa` is optional, for a bare denial             | Cache                             |
| `GET`, `PATCH /api/server`, schema  | As today  | `forwarder_timeout_ms`, `forwarder_retries`, `forwarder_concurrency`, `recursion_parallel`, `denial_without_soa_ttl`, `ecs_network`, and the forms `tcp://` and `h3://` of an entry | DNS, Resolving tab, Cache and DNSSEC tab, the forwarders field |

Each new setting has a rule in `Server::RULES`, with its default and its limits. Each has a row in
`manual/configuration.md`. A revision applies each, with no restart.

### What an operator sees

- Forwarders with a wait and retries of their own.
- With `forwarder_concurrency = 2`, two queries for most forwarded questions that a client waits
  for, a faster answer where one upstream is slow, and the counter of races.
- With `recursion_parallel` above 1, more queries to name servers, and a faster walk where a server
  of a zone is slow.
- With `denial_without_soa_ttl` above 0, fewer queries upstream for names that a forwarder denies
  without an SOA, and bare denials in the browse of the cache.
- `tcp://` and `h3://` entries in `forwarders`, and the transports `tcp` and `h3` in the DNS client
  and `tadoru dig`.
- With `ecs_network`, answers placed for the declared network.
- A picker of public forwarders in the console.
- The new refusals have their rows in `manual/troubleshooting.md`.

### Failure and crash points

1. Every exchange of a race fails, through every pair: the failure of today for a failed forward.
2. A candidate that fails rebinding protection or validation: the race goes on with the other.
3. A socket budget that runs out during a race or a group: the members that got a socket go on.
4. A loser with a write or a connect under way at the win: the write ends and the connection goes to
   its pool, bounded by the connect limit. The connection does not drain for it.
5. An HTTP/3 handshake that fails: the attempt fails, with no fallback. A GOAWAY: no new request
   starts on the connection. A request at or above its stream ID fails its attempt where the server
   resets it or closes the connection, and otherwise at its deadline (decision 660). The next query
   opens a new connection.
6. A `tcp://` connection that breaks: a waiting query fails, or goes once more on a new connection
   where the connection had answered before it took its ID, and the next query opens a new one.
7. A revision that changes a setting during a race: the race ends under the settings it started
   with, and the next question takes the new ones. A revision that lowers `denial_without_soa_ttl`
   drops the bare denials, and the limit of the cache holds a resolution that runs across it.
8. A crash or a restart: the bare denials are lost, because the snapshot skips them. Nothing else of
   this feature is state.

### The ADR this feature needs

Task 2 writes ADR-341, after ADR-340 that feature 04 holds. Its title: "Races judge before they
pick, a bare denial lives a set time, and a declared network stands in for a client (supersedes part
of `02-forwarder-and-cache/03-negative-caching.md` and of `05-recursive-resolver/08-ecs.md`, and
adds to ADR-038 and ADR-045)". The first file refuses every bare denial, and the second sends no
address but that of a client. No earlier ADR is superseded, and a bare denial adds one kind of entry
to the exceptions of ADR-038 and ADR-045. ADR-039, ADR-040 and ADR-048 hold, as the points below
keep them. Its points:

1. `forwarder_concurrency`, 1 by default as today, races two upstreams in one scheduler of the
   route where it is 2. `resolver` gives the replies, and `DnsService::fetch` judges them one at a
   time, with the one budget of the question. A candidate is judged as one reply is judged today:
   its code, then validation, then rebinding protection. A reply wins only where its code is not
   SERVFAIL, REFUSED, NOTIMP or FORMERR, and it passes both checks. Where none passes, the rules
   of today pick the reply that goes out. No candidate writes its answer to the cache before it
   wins. A candidate that runs out of a share of the budget that an earlier candidate reduced
   fails for that question alone: SERVFAIL, costly, with no failure entry and no hold, as point 6
   of ADR-179 says for a later half (decision 346). This decides the parked task of
   `05-latency-based-selection.md`.
2. A loser that still waits at the win is dropped, with no sample, and no new query of it leaves.
   A loser that already replied or timed out keeps its sample. Writes, connects and blocking jobs
   that started finish, with their accounting. A loser does not count toward the drain of a shared
   connection before the timeout of its attempt. A turn of exploration sends one upstream alone,
   so samples stay fresh.
3. `recursion_parallel`, 1 by default as today and 3 at most, asks that many distinct addresses at
   once at the first exchange with a zone. A query that carries the subnet of a client never goes
   in a group. The group stays inside the 64 queries of a resolution. A dropped member with no
   sample gets the grace of the race of two families: three times the time of the winner, and at
   least 10 ms.
4. Background work runs with `forwarder_concurrency` 1 and `recursion_parallel` 1. That is a
   prefetch, and each resolution of `Trigger::Background`. So the extra queries go only to
   questions that a client waits for.
5. A bare denial is an NXDOMAIN or a NODATA with no SOA in its authority section, an empty answer
   section, and no referral. `denial_without_soa_ttl` is 0 to 300 seconds, and 0 by default. It
   keeps a bare denial for the smallest of the setting, `maximum_ttl`, and the lifetime of its
   proof where it has one. `minimum_ttl` never raises it. A Bogus bare denial stays a failure, for
   `failure_ttl`. A bare denial is never served stale and never written to a snapshot. Above 0,
   the setting departs from the advice of RFC 2308 section 5, and from the rule of
   `03-negative-caching.md`.
6. `ecs_network` stands in for the address of a client, in the walk alone, where no option of the
   client decides. An ignored option and a SOURCE of 0 still send nothing. `AnswerIdentity` holds
   the network only where it is set, so the identity of a file of today keeps its bytes (ADR-040).
   The declared network can be the external network of the house, so the setting departs from RFC
   7871 section 10.
7. `h3://` is DoH over HTTP/3, in `resolver`, with `h3` and `h3-quinn`. It shares the QUIC
   endpoint of DoQ, and each connection has the client configuration and the pool of its own
   protocol. It never falls back to HTTP/2 or to plain DNS. (ADR-360 replaces `h3-quinn` with a
   glue of `resolver`'s own.)

The rest needs no ADR. The keys of the wait and the retries are settings. `tcp://` is one more form
of an entry. The catalog follows feature 02.

### Decisions

Zeus logged these picks as decisions 297 to 307, for the review of the maintainer.

1. 297: the form of DoH over HTTP/3 is the scheme `h3://`, with the URI of `https`.
2. 298: the loser of a race is dropped at the win, with no sample. Writes, connects and blocking
   jobs that started finish within their bounds. Exploration sends one upstream alone.
3. 299: a candidate wins where it passes validation and rebinding protection, in that order. The
   budget is shared, and no candidate writes its answer to the cache before it wins.
4. 300: a bare denial is a setting, 0 by default, up to 300 seconds, never stale, never in a
   snapshot, with the risk of circulation stated.
5. 301: the fixed network goes to the walk alone. An ignored option and a SOURCE of 0 still send
   nothing. One identity serves the lookup and the store. The departure from RFC 7871 section 10 is
   recorded.
6. 302: the parallel queries of recursion are a new count beside `hedge`, with the race of two
   families kept at 1.
7. 303: `tcp://` reuses its connections, as RFC 7766 asks, with keys per protocol.
8. 304: the catalog is a table of service profiles built into the server, with their evidence and
   their bounds, and no service whose name is a rival product.
9. 305: background work runs with `forwarder_concurrency` 1 and `recursion_parallel` 1.
10. 306: `AnswerIdentity` holds `ecs_network` only where it is set, so its form and today's bytes
    stay.
11. 307: a bare denial is capped by `maximum_ttl` too.
12. 346 (after the review of ADR-341): a candidate of a race can run out of a share of the budget
    that an earlier candidate reduced. It then fails for that question alone, as point 6 of ADR-179
    says for a later half: SERVFAIL, costly, with no failure entry and no hold.
13. 451 (the maintainer, 2026-11-09, Q3 (a)): where no candidate of a race passes, the reply that
    goes out follows a rank: a candidate that ran out of a reduced share, then a Bogus candidate,
    then a candidate with no verdict, then a rebinding refusal, then the route's own answer, its
    failure reply or its error. Two of one rank go to the earlier candidate.

## Tasks

Each task that adds a route or a field writes `manual/api.md` again, in the same commit:
`TADORU_WRITE_API_REFERENCE=1 cargo test -p api reference`. A task that adds a setting gives it a
rule in `Server::RULES` and a row in `manual/configuration.md`. It also writes fresh seeds of the
fuzz targets `setting_write` (`config`) and `settings_body` (`api`). A setting lands with its whole
behavior. Each task is one commit of about 400 changed lines of code and docs, with its tests on
top. The estimate of each is in brackets.

- [x] 1. Docs: this feature file, with the row of phase 11 in `docs/README.md`. [docs]
- [x] 2. Docs: ADR-341 in `docs/00-project/02-decisions.md`. In the same commit: the parked task of
      `02-forwarder-and-cache/05-latency-based-selection.md` names this file,
      `02-forwarder-and-cache/03-negative-caching.md` names the setting, and
      `05-recursive-resolver/08-ecs.md` names `ecs_network`. [about 200]
- [x] 3. `config`, `pipeline` and `tadoru`: `forwarder_timeout_ms` and `forwarder_retries`, with
      their rules, their inherited defaults, and `build_forwarding`. `manual/configuration.md`, and
      the refusal in `manual/troubleshooting.md`. Tests:
      - absent keys: a forwarder keeps `upstream_timeout_ms` and `max_retries`, against a literal
      - set keys: a forwarder takes them, and the walk keeps the old ones
      - a `forwarder_timeout_ms` past `resolution_deadline_ms`: refused
      - one attempt for each upstream with `forwarder_retries = 0` [about 250]
- [x] 4. `resolver`: one attempt of the loop of `Resolution` moves into a step of its own, with no
      change of behavior. Each rule of the loop of today stays in it, from the backoff to
      `rejected`. Tests: the tests of `Resolution` pass with no change. [about 300]
- [x] 4b. `pipeline`: a chase that leads a chain question reads the chain store again before it
      asks, so it asks nothing that another chase stored after its step read the store (the race
      found at the landing of task 4, decision 377). Tests: a chase held between its step and its
      join, until the other chase ended, asks nothing that the other chase stored.
- [x] 4c. `resolver` and `pipeline`: a chain reply carries the end of its TTL, the count of
      flushes of its leader and the flush epoch of its store, which `Chain::flush` moves. A chase
      that did not ask uses it only within all three, and a link lives no longer than the replies
      it rests on and is not stored after a flush of their store. The probe of a negative trust
      anchor moves the epochs of the stores, and until task 4g the count of the whole server too
      (decisions 385 to 387, reviews CR-P-001, CR-P-003, CR-P2-001, CR-P2-003, CR-A-001,
      CR-A-007, CR-C2-001). Tests: a reply serves another chase within its TTL, its flushes and
      its epoch; a link lives no longer than its replies, a TTL of 0 included, and is not stored
      from evidence of before a flush of its store; a child of a parent state read before a flush
      is not stored; a chase after a flush does not use a reply of before it; a probe fences the
      chain replies of before its flush and, until task 4g, ends the holds of chases; a walk asks
      alone past a reply it must not use.
- [x] 4d. `resolver` and `pipeline`: a chase keeps each flight that it led and answered open until
      it ends, where another chase could use the reply now, so a chase that joins late reads the
      reply in place of asking it again, a DS set included. A budget of 4 MiB bounds the kept
      replies of every store (decisions 384 to 386, reviews CR-P-002, CR-P-004 to CR-P-006,
      CR-P2-002, CR-P2-004, CR-A-002 to CR-A-006, CR-C-003 to CR-C-006). Tests: an answered question
      stays open and keeps its place; the budget holds at its edge and under threads at once; a
      kept reply is charged what it holds, sparse vectors included; open flights stay inside the
      256 of a store; a chase that joins late reads the open flight; a reply of TTL 0 does not keep
      its flight; a walk reads an open flight at once; a chase after a flush does not use it; a
      cancel, an unwind and the deadline let the flights and their bytes go, a blocking step that
      outlives the chase included; a leader that heard nothing lets its flight go at once; a
      reload keeps or leaves the flights with the store. Control: the test of the chain steps of
      two chases passes 100 times of 100 under load.
- [x] 4e. `resolver`: a child link ends no later than the parent keys that proved it. Today a
      child that a chase proved with parent keys whose evidence ends at T1 is inserted under the
      parent link that the store holds at the time of the write, which another chase may have
      replaced with other keys that end later; the child can then live past T1 (review CR-C-001,
      older than tasks 4c and 4d). Test: prove a child, replace the parent in the store between the
      validation and the insertion, and assert that the child ends by T1.
- [x] 4f. `resolver`: the flush count is checked under the lock that orders the insert against the
      flush. Today a chase reads the count, a flush moves it, removes the links and moves it again,
      and the chase then inserts its old link, which a new chase reads from the store (review
      CR-C-002, older than tasks 4c and 4d). Test: a barrier between the check and the insert, a
      flush that runs to its end there, then the release: the link is not stored.
- [x] 4g. `resolver` and `pipeline`: the epochs of the parent evidence are carried into each
      write, so a probe of a negative trust anchor fences the chain stores alone and no longer
      moves the count of flushes of the whole server. Today a chase keeps parent states in
      `Chase::zones`, read from replies or from the store, with no epoch, so only that count stops
      it from writing a child from a parent that a probe flushed and proved again (decision 387,
      reviews CR-A-001 and CR-C2-001). Tests: flush and restore a parent P between a chase's read of
      P and its write of a child, with only the epoch of the store moved: no Insecure child is
      stored; a chase hold written before a probe still stands after it.
- [x] 4h. `core` and `pipeline`: the count of flushes of the server sees a read during a flush.
      `Flushes` gains a count of the flushes that run, as each chain store has, and
      `DnsService::flush` begins and ends a flush around its removals. Before, a resolution that
      started during a cache flush read a count that held until the second move. DS evidence from
      the `Delegations` of the walk, read before that store is flushed, could then prove a link that
      outlived the flush. The link was a checked proof, never a Bogus one (plan O1 of tasks 4e to
      4g). Built: `Flushes::begin` marks the flush running and moves the count, and the drop of
      what it returns moves the count and ends the mark, in the orders of the chain stores; a
      `Seen` that sees a mark never holds. `Flushes::moved` is gone. Tests: a read of the count
      between the two moves of a flush does not hold; a read while two flushes run does not; a
      flush that unwinds ends; every order of two flushes and a read; a link written from a count
      read inside `DnsService::flush`, after its removals, is not stored; the count of a read before
      the flush no longer holds at its first removal. [about 120]
- [x] 4i. `resolver`: the chain store uses `tadoru_core::Flushes` and `Seen` in place of its own
      copy of the mark protocol, which removes about 80 lines of `chain.rs` and one order test
      (review FC-A-004). Built: `Epoch` holds the `Seen` of the `Flushes` of its store, and
      `Chain::flush_all` holds a `Running` of each store until its last removal, with no change
      of behavior. The order test of the chain store goes. The order test of `Flushes` asserts its
      case of a write before the removal of a flush, and a new test holds the mark of a store
      that a flush already passed (review CM-P-001). [about 100]
- [x] 5a. `resolver`: the scheduler gets ready for a race, with no change of behavior.
      `Schedule::begin` splits into `place` and `ready` around its wait. `Turn` gains the turns of
      a second member. `Attempt::exchange` owns what it sends, with `Arc<Sends>`. The move search
      of `Schedule::end` passes over a set of members that are out, empty in the single path.
      Tests: the tests of `Resolution` pass with no change. A move search that is given a busy
      upstream passes over it to the next connected one, and ends with `NoSocket` where none is
      left. In the single path, an address with no allowance left skipped at a retry still waits
      the backoff and counts the retry, and an unwalkable address waits for neither, against
      literal counts. [about 200]
- [x] 5b. `resolver`: `choose_among` answers why it chose, and `Order::sampling` reads it, with no
      change of the order. An open upstream with no sample is `Unknown` even where it is the one
      open (review ATH-5B-01). Tests:
      - the reason of each branch (fastest, exploration, no sample, one open), against a counter
        set by hand, and a lone open upstream with no sample is `Unknown` and its order samples
      - choices on four threads at once each name the branch of their own turn
      - the order read again after a probe carries the reason of that read
      - every pattern of rests over three upstreams, and three with an upstream with no sample, at
        the turns 0, 89, 90, 99 and 100: the order, whether it samples, and how far it moves each
        counter, against literals (review ATH-5B-02) [about 100]
- [x] 5c. `resolver`: the path of a race, with no race yet. `Path::absorb_leaving`,
      `Path::lose_replies`, and the join of the steps of the members, their roles, the judgement
      paths and the selected member. The new module `resolution/race.rs` is declared in
      `resolution.rs`, and its items carry a narrow `cfg_attr(not(test), expect(dead_code))` that
      5d removes (RACE-16). Tests:
      - the selected step is last and is what `Path::answered` reads, though it started first. Each
        other candidate is `Lost`, a failed member keeps its outcome, and a judgement follows its
        member
      - a failure reply that is selected is the answer, and with nothing selected `answered` finds
        nothing
      - a judgement of 70 chain questions leaves the 64th place to the selected step, and 8 in
        `left_out`
      - a step of a judgement with the purpose `Answer` is a chain question, never the answer
      - `absorb_leaving` keeps its spare places, and `lose_replies` leaves a timeout and a chain
        question as they are [about 130]
- [x] 5d. `resolver`: `Resolution::race`, `Race::next`, `Race::settle`, `Race::unanswered` and
      `Race::join`, with no setting: the pairs, admission, the sampled turn alone, the state that
      outlives a drop of `next`, the count of a dropped member, and the waker rule. The allowances
      of dead code of 5a to 5c are gone. `Race::raced` says that two members were out at once and
      both sent a query. A candidate arrives when its exchange completes, members that complete
      together end one at a time and stay out until then, and a move goes on from the cursor
      (reviews R5D-V2-01, R5D-V2-02, A-01, A-02). Tests, on loopback servers that answer after a
      delay:
      - candidates come in the order of arrival, and `settle` drops the rest: the loser's server
        hears one datagram, the loser counts once in `dns_upstream_queries_total` and
        `dns_upstream_chosen_total` with no sample, a second `settle` counts nothing, the second
        member of the first pair is no retry, and the path ends with the winner
      - after `settle`, no stream after TC, no retry without OPT, and no sample of a silent loser.
        Without it, the stream, the retry and the sample come
      - a candidate arrives when its exchange completes, after a datagram of another ID too, and
        replies that came while the race was not polled come out in the order of the members
      - members that complete together end one at a time: a fail and an answer give the answer
        with no new pair, and two fails twice are charged in order
      - three upstreams where only the third answers: the second pair gets it, as one retry
      - a turn of exploration and an upstream with no sample go alone and get their sample. A
        turn of the fastest sends two
      - after a sampled turn that fails, a pair races. After one that gives a candidate, nothing
        starts
      - a budget of one socket runs one exchange and is no race, one upstream of two addresses
        asks one at a time, and so do two upstreams of one address
      - an upstream at rest goes beside nobody
      - a skipped place is filled again in its pair: in the first pair with no retry, in a later
        pair after its backoff as one retry, the same with `next` dropped every millisecond
      - a move after a socket shortage fills its place in the pair, and goes on from the cursor
      - an upstream with no sample short of sockets stays alone, with no sample
      - with no candidate, `unanswered` gives the last failure reply and its member
      - `next` dropped during a backoff, while every member waits, and with a candidate queued
        loses nothing
      - a race dropped from outside counts what ended, and the race is `Send`
      - property: 418 cases of three servers that answer, fail, keep silent or truncate, in two
        orders, settled or run to the end, listed apart, as one upstream of two addresses, or as
        one address twice, and with more attempts than upstreams. Each exchange counts once, each
        server hears and is charged what the steps say left, nothing leaves after the end, and no
        member goes out beside its upstream or its address [about 350]
- [x] 6. `resolver`: the pending table of DoT marks an entry that `settle` drops as settled, a
      settled entry does not count toward `DRAIN_AT` before its own deadline, and an `ask` that finds
      the drain due closes a connection that no query waits on. Tests:
      - 40 losers of a live server, settled while their frames wait, leave the connection open with
        their IDs, the late replies free them, and the next query is answered. A query that stops
        waiting with no mark is abandoned at once
      - 16 settled entries before their deadline leave the connection open. After it, the next
        query is refused, and with nothing waiting the connection closes and the stream ends
      - with a query still waiting, the refused ask leaves the connection open until that query
        leaves
      - a settled entry keeps its ID past its deadline, the late reply frees it and reaches nobody,
        and a settled frame that never left frees its ID at once
      - `Schedule::lose` marks the exchange settled before it drops it
      - a drain that an ask finds due with nothing waiting, and a budget of one socket, still moves
        the query once to a new connection, after the old stream dropped. The stream drops before
        its release is published, and a replacement of another caller waits for the release too
      - the deadline runs from the write with the limit of its own frame, a settle in the middle
        of a write leaves the frame whole, 15 aged entries leave the connection open and the 16th
        drains it, a close frees a settled ID, and a settled frame that never left spends nothing
        [about 200]
- [x] 7a. `pipeline`: `Forwarder::forward_traced` splits into `Forwarder::judge`, which answers a
      `ForwardJudged` with its typed failure, reads the time the reply arrived and the flag
      `alone` of the candidate, and `Forwarder::unanswered`, both with the one `Judging` of the
      question (`Forwarder::judging`). No change of behavior. The field `failure` carries a narrow
      `cfg_attr(not(test), expect(dead_code))`, which 7c removes (RACE-16). Tests:
      - the tests of `pipeline` pass with no change
      - a reply judged 30 s after it arrived has its TTL of 300 aged to 270, and one judged at
        once keeps 300 or 299, and each answer keeps the arrival it was given
      - each failure of the single path is typed: a failure code, Bogus, a chase with no verdict
        (`Unjudged(Unknown)`), and `Spent` where `alone` holds, for a deadline spent and for a
        share of the budget spent
      - a chain question to a learned stub past its expire is `Unjudged(StubExpired)` with code 22,
        with `alone` and without it: only `Unknown` becomes `Spent` [about 200]
- [x] 7b. `pipeline`: the rank of the reply where no candidate passes, as one pure function over
      the typed failures and what the route said, with no caller in the query path yet: `fallback`
      over the failed candidates answers the one whose answer goes out, or none where the route's
      own answer goes out. `Failure` gains `Refused`, which the loop of 7c sets. The function and
      the variant carry a narrow `cfg_attr(not(test), expect(dead_code))`, which 7c removes
      (RACE-16). Tests:
      - each rank beats every rank after it, in either order
      - ties go to the earlier candidate, and the two kinds of `Unjudged` are one rank
      - a failure code goes to the route's own answer
      - two SERVFAIL answers of different causes, `Spent` and `Unjudged`, rank apart [about 130]
- [x] 7c. `pipeline` and `tadoru`: `Concurrency` in `Forwarding`, `Forwarder::race`, the loop of
      judgement in `DnsService::fetch` with `Race::next` polled while it judges, the source guard of
      the upstream, background work at 1, `dns_forward_races_total`, `manual/observability.md` and
      `10-web-console/06-query-log.md`, and the end of the allowances of 7a and 7b. The binary sets
      `Concurrency::One` until task 8. Tests:
      - a fast SERVFAIL and a slow answer give the slow answer, and a fast answer and a slow one
        the fast one, with both asked, each counted `first`. With one at a time, the first upstream
        alone is asked, and no race is counted
      - a fast Bogus answer and a slow Secure one give the Secure one, counted `later`, and nothing
        of the Bogus one is in the cache. A Bogus candidate and a SERVFAIL give a client with CD the
        Bogus data, counted `none`
      - a prefetch of a route with `Two` asks one upstream, and a question that a client waits for
        asks both
      - one budget for the question: a fast reply that spends 15 of the 16 failed crypto calls and a
        slow Secure one give SERVFAIL, spent and not failed, with no failure entry and no hold of
        the client, and the next question gets the Secure answer. The same with DNSSEC OK, with no
        Spend of the caller, with a fresh one, and as a later half with a reduced share, where the
        answer names no upstream
      - a candidate that waits while another is judged ages from its arrival: a Secure reply of three
        seconds, queued 2.1 seconds behind a Bogus one, goes out with one second left, counted
        `later`. Where the first is Secure, it wins after the second completed: it names the first
        upstream, and the step of the second is lost
      - rebinding protection reads each candidate: a fast private address and a slow public one
        give the public one, with no refusal counted; two private addresses give SERVFAIL with the
        source and the upstream, counted once; an alias into a zone of this server loses to a clean
        answer; an allowed private address goes out and is not cached
      - where nothing passes: an unjudged answer names no upstream and keeps the steps of its chase;
        two failure codes give the failure reply, which names the upstream of its code, counted
        `none`; two silent upstreams give the error answer, counted `none`; a later half past its
        deadline starts no race and asks nobody
      - a turn alone that answers counts no race, and a failed turn alone and the pair after it
        count one
      - a Bogus reply of three seconds that goes out after a wait of 2.1 seconds for the other
        exchange has exactly one second left; with the moments set by hand, the reply that goes out
        loses the whole seconds since its arrival less those its judgement took, in the answer and
        the authority sections, a lifetime of zero stays zero, and one of one second judged at 0.6 s
        and sent at 1.2 s leaves with none
      - behind stale data, a spent race writes no recheck entry and the stale answer stands
      - on a route that does not validate, a race with every member silent writes the recheck entry
        behind stale data; with DNSSEC OK it bypasses the cache, costs the question and holds the
        client off, and a spent later half costs the machine [about 360]
- [x] 8. `config` and `tadoru`: `forwarder_concurrency` in `raw.rs` and `Server`, its rule, its
      line in the default `server.toml`, and the wiring in `build_forwarding`.
      `manual/configuration.md`, with the row of `max_concurrent_resolutions`. Fresh seeds of
      `setting_write` and `settings_body`, and `manual/api.md`. The pipeline changes no code: 7c
      reads `Concurrency`. Tests:
      - the rule: 0 and 3 refused with the name of the setting, 1 and 2 taken
      - absent reads 1, and 2 reads 2; the shape of the file writes the value, and a file with 2
        writes back and parses to 2, in the round trip of the far ends of the file too
      - the forwarding of a file with no key and with 1 is one at a time, and with 2 two at once
      - with 2, three names make four queries over two forwarders of the list, two each, and as
        many over the `to` of a `[[forward]]`. Control: with 1, three names make three queries
      - on one service, a reload from 1 to 2 over the same list keeps the samples, and the next
        question asks both forwarders
      - a prefetch with `Two` asks one upstream (7c) [about 200]
- [x] 9a. `resolver`: the bookkeeping of the hedge takes a list, with no change of behavior. `ask`
      keeps a list of the members that lost. `Pending` records the step of each member by its place,
      in member order. One rule (`admits`) admits each member that `hedge_for` sends beside its
      lead. The plan of task 9 split it into 9a to 9d (decisions 455 and 456, review WG-16). Tests:
      - the tests of the walk pass with no change, the hedge and the race of two families included
      - the steps of three members go in member order wherever the member read sits, a read that
        sent nothing leaves no step, and an exchange outside a hedge is member 0 alone [about 120]
- [x] 9b. `resolver`: one engine for the hedge and the race of two families, `Group` in
      `iterate/group.rs`, which `Iteration::race` runs. A tie goes to the lead. The arrival of a
      reply is the end of its exchange, through the grace. At the settlement of the group, a loser
      that ended is booked. An address that sent nothing is not held as asked. Each of the four is
      a correction with its own test (decision 456). Tests:
      - the end of the lead before the delay, useful or not, starts no second
      - a tie goes to the lead, and a ready member that is not polled does not advance
      - the stamp of the arrival survives the grace, judge reads the zone cut of a referral with
        it, and the grace has one deadline
      - a loser booked once, a useful loser is no refusal, and a stream that failed after TC is no
        refusal, as a loser or as the reply read (review 9B-01)
      - the sockets of a dropped member go back before the next exchange needs both
      - a drop of the walk with a reply that asks for more sends nothing, and a drop with a TCP
        query not sent gives it back, at a gate of the client for tests (review WG2-07)
      - a member of the grace still opens its stream after TC (review WG2-04)
      - one case per row of the accounting of a member, a datagram with TC and then no socket
        included (review WG2-02) [about 250]
- [x] 9c. `resolver`: a wait that the deadline of the walk cut is no silence of its server (review
      WG-13). Tests: three cut losses do not rest an address and three uncut ones do, and a timeout
      after TC is no silence, cut or uncut. [about 30]
- [x] 9d1. `resolver`: the reservation of the first query of each member of a group, with no
      caller yet. `Budget::reserve` takes up to the queries wanted at once, where the bound has
      room. It answers a guard, `Reserved`, whose drop gives back what no `Sends` took. A `Sends`
      built with `holding` takes one query of the guard for its first query. It gives the query
      back where it drops unused (reviews WG-07, 9D1-02, 9D1-03). The plan of 9d split it off,
      because 9d passed 400 lines. Tests: a reservation takes what the budget holds and no more. The first query of a
      reserved `Sends` takes nothing more. A `Sends` with no reservation is refused where the
      reservation took the last room. A reserved query unused or cancelled goes back once. A guard
      gives back what no `Sends` took. A first take that the allowance refuses keeps its reserved
      query (review 9D1-01).
      [about 60]
- [x] 9d2. `resolver`: the group of the walk, with no setting: `Parallel` and
      `Iteration::with_parallel`, its members, its admission with a reservation of the first
      queries, and their states. `Iteration::lose` books each loser. An exploration turn goes alone.
      A member with no sample, and the probe, get the grace. A local refusal lets the walk go on. A
      query with a client subnet goes alone where its zone can carry the subnet, and the hedge keeps
      its rule. Tests:
      - 3 members to a zone of three servers: the first useful reply is read
      - a lame first reply and a useful second: the second is read
      - a walk with room for 2: a group of 2, and the third candidate is no member
      - two names on one address: one member. Three addresses of one name server: a group of three
      - every member silent: the zone is silent. A local refusal of one member: not silent, and a
        fourth server answers
      - a silent member with no sample: measured as a failure after one group, and not the lead of
        the next
      - a walk near its 64 queries: refused past them, with each loser charged once
      - a query with a client subnet: one query, as today, where the zone can hear it, and a group
        that sends no option toward a top-level domain. The hedge of `One` keeps its rule toward a
        top-level domain and a zone of `ecs_exclude`. The root of these walks has one server, so it
        has no row
      - an exploration turn goes alone, the probe gets the grace, the claim of a probe outlives a
        drop, and the reservation holds each first query beside a stream that the bound withholds
      - a member refused its socket is asked again alone, with three servers, with three addresses
        of one server, and before a fourth server. A refused lead is asked again. A member refused
        again stays marked, a fourth server answers, and with none the walk ends with no socket
        and the zone is not failing. A stream refused after TC ends the zone the same way, and
        so does an escalation refused its socket. A member asked again that replied ends its
        server
      - the steps of a group go in member order, a drop of the walk ends a group, also during the
        grace, and a group counts no hedge
      - property: 256 cases of three servers of four kinds, with `Two` and `Three`, in two orders
        of the replies [about 400]
- [x] 10. `config`, `pipeline` and `tadoru`: `recursion_parallel`, its rule, the wiring, background
      work at 1, and the rows of `recursion_parallel` and `hedge`. `manual/configuration.md`. Tests:
      - with 2, two queries at the first exchange
      - with 2 and `ecs_send` set, a query below a top-level domain carries the option and goes
        alone, and the same zone in `ecs_exclude` gets a group (decision 547 Q1: the case of
        `ecs_network` moved to task 18)
      - a prefetch with the setting at 3: one query at the first exchange
      - control: with 1, the hedge and the race of two families of today
      - the walk of a stub in both modes, and the lookups of its servers named outside it
      - the chain questions of a prefetch of a stub and of a `[[forward]]`, the fetch of the root
        keys and the probe of a negative trust anchor: one server at a time (decision 547 Q3)
      - a walk keeps its setting across a reload, with a referral held across it (review RP10-002)
      - a race whose chain question goes to a group holds four sockets, and with a budget of three
        the group gets two and the answer comes (review RP10-003)
      - the probe of a negative trust anchor on a cold chain sends no group, and still asks each
        server (review RP10-004) [about 200]
- [x] 11. `core`, `cache`, `resolver`, `api` and `tadoru`: `Denial` and `cached::Kind` hold an
      optional SOA, with no bare denial stored yet. Each reader of the SOA reads the option.
      `manual/api.md`. Tests, each with an SOA as today and with none:
      - `proof_of` puts no SOA in the authority section where it has none
      - `cached_child` sets the TTL of an SOA only where one exists
      - the writer of the snapshot skips a denial with no SOA, and a snapshot reads back with no
        change of format
      - `GET /api/cache` maps it to an optional `NameDenied.soa` [about 350]
- [x] 12. `cache` and `tadoru`: the store of a bare denial. The limit in `TtlLimits`, with the
      default of the struct literal of the binary. `Cache::insert_bare_denial`, which reads the
      limit inside the write lock of the shard, with the cap by `maximum_ttl`. No stale service, and
      the drop of every bare denial, shard by shard after the limits are published. Tests:
      - a bare denial expires at its lifetime, with `minimum_ttl` above it
      - with `maximum_ttl` below the limit, `maximum_ttl` is its lifetime
      - with the limit at 0, nothing is stored
      - an insert paused before the write lock of its shard, while the limit goes to 0 and the drop
        runs: it stores nothing
      - with `stale_ttl` on, it is not served past its lifetime
      - the drop clears each bare denial and no other entry
      - a positive answer replaces it
      - the browse shows it with no SOA
      - a bounded run of `snapshot_decode`, 60 seconds [about 350]
- [x] 13. `pipeline`, `config` and `tadoru`: `denial_without_soa_ttl`, the rule of what a bare
      denial is, its verdicts, and the wiring of the binary that sets the limit at the apply of a
      revision. `manual/configuration.md` with the risk of circulation, and RFC 2308 in
      `docs/00-project/03-rfc-index.md`. Tests:
      - an NXDOMAIN and a NODATA with no SOA: kept for the setting, and not at 0, counted by the
        queries upstream
      - an alias chain with nothing at its end: chased, not kept as a denial
      - a referral of the walk: not a denial
      - a Secure proof with a shorter life than the setting: kept for the proof's life
      - a Bogus bare denial: a failure for `failure_ttl`
      - a revision from 300 to 0: no bare denial served after it
      - a revision to 0 while a resolution runs: the resolution stores nothing [about 300]
- [x] 14. `core`, `config` and `resolver`: `tcp://`, the form of the entry, its checks, and
      `Pool<TcpConnection>` with the rule of settled entries. `manual/configuration.md`, and RFC
      7766 in the index with phase 11. Tests:
      - an entry with and without a port, and each refusal of a plain entry
      - two queries on one connection at once, each with its own ID
      - a dropped query, and its late reply thrown away
      - a write broken in the middle: the waiting queries fail, and the next query reconnects
      - an idle connection closed, and a connection that the server closed, opened again
      - a DoT and a `tcp://` connection to one address: two keys [about 400]
- [x] 15. `resolver`: the QUIC endpoint opens each connection with the client configuration of its
      protocol, so DoQ and a second protocol share it. No change of behavior. Tests: the tests of
      DoQ pass, and one endpoint holds one socket of the budget. [about 200]
- [x] 16. `core` and `config`: the form `h3://`, with no transport yet. `Forwarder::parse` reads an
      `h3://` entry by every rule of an `https://` entry, and then refuses it with
      `ForwarderError::Http3NotYet`, so no file and no target of the DNS client holds one (decision
      626). `manual/configuration.md` and `manual/troubleshooting.md`. Tests: the entry beneath its
      refusal and its URI of `https`, each refusal of `https` in its order, both forms of the DNS
      client, and every other form with its result. [about 150]
- [x] 17. `core`, `config`, `resolver`, `pipeline` and `tadoru`: the client of HTTP/3 for
      forwarders. `Encryption::Http3 { path }` with the scheme `h3`, the port 443 and its written
      form, and the reader takes `h3://` in place of `Http3NotYet`. `Upstream::of`, now
      `Upstream::routed`, makes an upstream of HTTP/3, and `no_forward_points_here` checks an `h3://` entry against
      `http3_listen`. Every match on `Encryption` gains its arm: `client_target.rs` of `core`,
      `upstream.rs`, `dns_client.rs` and `dns_client/ask.rs` of `resolver`, and the test of
      `pipeline` (review H3-P-003). No `Transport::Http3` here: `core::Transport` is the transport
      that a query arrived on, for the query log, the metrics and the API (review H3-A-001). The DNS
      client refuses an `Encryption::Http3` target in `client_target.rs` before any `Transport` is
      computed, in both forms, until task 21. No target of HTTP/3 reaches a `Transport`: no
      `unreachable!` and no label of `https` stand for it, also for a target that code builds by
      hand, such as `ClientTarget::Encrypted(EncryptedForwarder::new(...))`, which skips the
      refusal of the text and reaches `ClientTarget::transport` or `ClientServer::pinned` (review
      H3-K-001). The maps from `Encryption` to `Transport` are `encrypted_transport` of
      `client_target.rs` and `ClientProtocol::transport` of `resolver` `dns_client.rs`, and the
      second also feeds `ClientQuery::first` and the refusal of the plain client in
      `dns_client/plain.rs`. The plan pass of this task picks one of two ways: protocol types of
      the DNS client that hold no HTTP/3, with a checked conversion that refuses a target built by
      hand; or maps that can fail, whose refusal comes before any attempt. Either way `ask` needs a
      path of refusal with no attempt, because a `ClientReply` holds an attempt, and an attempt a
      `Transport`. `BadScheme` names `h3`. The checks that a new variant skips without a
      word each get the arm of `h3` and a test (review H3-A-002): the `(` of a path that
      `EncryptedForwarder::by_proxy` refuses for `Https` alone, the path that `Display` writes for
      `Https` alone, `address_example` of `client_target.rs` (which takes `h3` since task 16), and
      `shown` of `api` `dns_client/request.rs`, which shows `tls`, `https` and `quic` alone. Its
      configuration with each bound of the table, `Pool<H3Connection>`, the driver task, the
      request, the rules of the answer, GOAWAY, and the reset of a dropped request.
      `manual/configuration.md`,
      `manual/encrypted-dns.md`, the crate map of `docs/00-project/01-architecture.md` and the
      `description` of `resolver`, and RFC 9114 and RFC 8484 in the index. Tests with a test
      certificate:
      - an answer over HTTP/3, and a second query on the same connection
      - a server that offers no `h3`: the attempt fails, with no fallback
      - a status that is not 2xx, a wrong media type, a body over 65535 bytes, and a header section
        over 16 KiB: each fails the attempt, and a 204 with a DNS body answers (decision 659)
      - the `Age` header comes off the lifetimes
      - a peer that opens a fourth unidirectional stream, or a bidirectional one: it cannot
      - a GOAWAY: a request below its ID answers, a request at or above it fails where the server
        resets it or closes the connection, and otherwise at its deadline, because `h3` does not give
        a client the ID (decision 660). No new request starts after the GOAWAY, and the next query
        opens a new connection
      - a dropped request resets its stream
      - the label `h3` on the metrics
      - the controls: `config` takes an `h3://` entry, an `h3://` entry at an `http3_listen` of this
        node is refused, and the DNS client still refuses both forms of an `h3://` target [about 400]
      - [x] 17a. `resolver`: the QUIC endpoint moves to `Encrypted`, which gives it to DoQ, the head
            of a DoH answer is one function (`doh::head`), and `UpstreamProtocol::ALL` sizes every
            count of transports. No change of behavior
      - [x] 17b. `resolver`: the adapter of `h3` over quinn in place of `h3-quinn`, with its bounds
            of octets and its drops, and the client configuration of HTTP/3 (decision 660, the ADR
            that supersedes point 7 of ADR-341)
      - [x] 17c. `resolver`: the client of HTTP/3, `UpstreamProtocol::Http3` and the dispatch
      - [x] 17d. `core`, `config`, `resolver`, `api`, `pipeline` and `tadoru`: forwarders take
            `h3://`, the types of the DNS client with no HTTP/3, the manual and the docs
- [x] 18. `config` and `pipeline`: `ecs_network`, its checks, `Deciding::asker`, and
      `AnswerIdentity`. `manual/configuration.md` with the cost of privacy, the refusals in
      `manual/troubleshooting.md`, and RFC 7871 in the index. Tests:
      - a client with no option, on a private address: the prefix of its family goes out, and the
        lookup reads the same key
      - an untrusted option with SOURCE 0, and one with a subnet: nothing goes out
      - a trusted SOURCE of 0 sends nothing, and a trusted subnet is sent as today
      - a client of a family with no prefix: as today
      - a prefix longer than `ecs_send`, a private prefix, two of one family, and `ecs_network` with
        `ecs_send` off: refused
      - with `recursion_parallel = 2` and `ecs_network` set, a query below a top-level domain
        carries the option and goes alone (moved from task 10, decision 547 Q1)
      - a refresh and a hold of a failure read the same asker
      - today's settings give the bytes of today's identity, against a literal
      - a revision that changes the network serves none of the old tailored answers, with two
        networks that one stored SCOPE covers, a plain answer, and a resolution held across the
        change (review EN-P-001)
      - a public client of the declared family, a trusted SOURCE longer than `ecs_send`, and a
        trusted private subnet, with the FAMILY, SOURCE and ADDRESS that go out, and no option in
        the answer of a declared client (review EN-P-002)
      - two declared clients share one exchange, while a trusted other network and a SOURCE of 0
        each get their own (review EN-P-003)
      - a declared `/20` stores for its exact SOURCE, and its refresh carries the `/20` (review
        EN-P-004)
      - a plain answer answers where no tailored one is stored, and a tailored one wins (review
        EN-P-005) [about 400]
- [x] 19. `config`: `config::catalog::FORWARDERS` and `ForwarderProfile`, with the evidence of each
      profile and the tests of the rules that a test can hold. The manual example of encrypted
      forwarders names a service whose name is a rival product today, and this task replaces it. The
      review reads the evidence. [about 350]
- [x] 20. `api`, `tadoru` and the nightly job: `GET /api/forwarders/catalog`, with `in_use`. The
      ignored test `catalog_forwarders_answer` in `tadoru`, run by `extended-checks.yml`.
      `manual/api.md`. Tests:
      - every profile, and the response under 64 KiB
      - `in_use` of a list of entries in `forwarders`, of the `to` of a `[[forward]]`, and of a list
        in another order
      - a part of the list: not in use
      - a viewer reads it [about 250]
- [x] 21. `core`, `pipeline`, `config`, `state`, `api`, `server`, `resolver` and `tadoru`: the DNS
      client of feature 03 takes `tcp://` with a host name and `h3://` as forms of its target, and
      `h3` as a transport, and `Transport::Http3` comes with its arms. A query that arrives over DoH
      on HTTP/3 gets its own label `h3` in the query log, the metrics and the API, apart from
      `https`, and old rows keep `https` (decision 678, review H3-A-001). It removes the refusal of
      an `h3://` text that task 16 put in `ClientTarget::parse`, with the refusal of task 17 before
      a `Transport` (review H3-K-001). The route, `tadoru dig` and `manual/dns-client.md` stay in
      feature 03, whose tasks 15 to 19 carry their HTTP/3 and named-TCP parts (decision 679). Plan
      and its pass: decision 679. The body and the trailers are read under `http3_cut::guard`
      (CH-A-001, decision 685), with the cut DATA frame test of task 26. "As built (task 21)"
      below. [about 1000, in four commits]
      - [x] 21a. `core`, `pipeline`, `config`, `state`, `api` and `server`: `Transport::Http3` and
            the label `h3`, `Transport::is_http` for each rule of DoH (the refusal of an update),
            migration 19 of the query log, the words of the API, and the selection of HTTP/3 in
            the fuzz target `pipeline`. The DNS client still sends no HTTP/3
      - [x] 21b1. `core` and `resolver`: `ClientEncryption::Http3` and the conversions that take
            every entry, and the endpoint of an attempt over QUIC shared out of the attempt over
            DoQ, with no change of behavior (review CH-X-007)
      - [x] 21b2. `resolver`: the attempt of the DNS client over HTTP/3, with a target that code
            builds
      - [x] 21c. `core`, `api` and `tadoru`: the forms `tcp://name` and `h3://`, the word `h3` of
            the request, the lease of the HTTP/3 listener, and the lines of feature 03
- [x] 27. `core`, `resolver` and `api`, a follow-up of task 21: `ClientEncryption` and
      `ClientEntry` mirror `Encryption` and `EncryptedForwarder` since task 21, so fold them into
      those two: `ClientTarget::Encrypted(EncryptedForwarder)`, `ClientTransport::Encrypted` and
      `ClientProtocol::Encrypted` of an `Encryption`, with `Encryption::transport`. No change of
      behavior; the test of `api` that no type of a target has `Deserialize` holds for the types
      that remain (decision 679, Q2). [about 150]
- [x] 22. `resolver`, a follow-up of task 15: a QUIC handshake that the client refuses with TLS
      alert 51 (`decrypt_error`) is a failure of the certificate, not of the handshake. rustls sends
      that alert where a root has the name of the issuer but did not sign the certificate
      (`BadSignature`), and `CERTIFICATE_ALERTS` of `quic.rs` leaves it out, so the attempt reads
      `handshake`. Find which other refusals of the client send alert 51 before the change. Test: a
      server whose certificate names the issuer of a root that did not sign it fails with
      `certificate`. [about 40]
- [x] 23. `resolver`: the test `a_settled_loser_sends_nothing_more` of `resolution/race.rs` holds the
      loser by real time: servers that answer after 10 and 60 ms, and a sleep of 400 ms before it
      counts. Under load the winner can answer after the truncated loser, so the race goes on and the
      loser counts 5 queries in place of 1. It failed once in the landing of 11.03 task 12 and passed
      8 of 8 reruns (decision 579). Hold the loser at a gate that the test opens after the settle, and
      count with no sleep. [about 60]
- [x] 24. `config`: a refused entry of `forwarders` shows the scheme of its text only where it is
      `tcp`, `tls`, `https`, `quic` or `h3`, and says "the entry" for any other, so a text such as
      `secret123://dns.example` never comes back in the refusal. The DNS client of 11.03 task 13 does
      the same, with "the server" (review CC-001, decision 584). As built: `shown_forwarder` in
      `crates/config/src/server.rs`. A refused `udp://` entry now starts with "the entry", a refused
      `tcp://` entry that names no address is "a tcp:// entry", and a plain entry that is no address
      withholds its text (`PlainNotAnAddress` in `core`, review FT-A-003). Test: a secret in the
      scheme, and each known scheme. [about 40]
- [x] 25. `config` and `api`: the catalog writes each plain entry as the server shows a plain entry,
      with its port, such as `9.9.9.9:53` and `[2620:fe::fe]:53`, so the console's add of a service
      that is in use does not add it twice (decision 654). Test: each plain entry equals the shown
      form of its parsed value, and `in_use` holds for the shown and the bare form. [about 80]
- [x] 26. `resolver`, a fix of task 17: a server of HTTP/3 that ends its stream inside a DATA frame
      makes `h3` 0.0.8 panic in `recv_trailers`, in a release build too, where `h3` reads the end
      only after it handed out the last octets of the frame (review CH-A-001 of task 21). As built
      (decision 685): `http3_cut::guard` runs the reads of the body and of the trailers under
      `catch_unwind`, and gives `CutFrame` where a poll panics at that assert. Any other panic
      unwinds on (review HP-A-001). The forwarder fails the attempt as `protocol`, with the reason
      "a DATA frame cut by the end of the stream" and no resend, and closes the connection with
      `H3_FRAME_ERROR`, as `h3` does where it read the end before it took the octets (RFC 9114
      section 7.1). The connection is marked broken before the close, so each other request on it
      fails as `protocol` with no resend, also before the driver sees the close (review HP-X-001).
      The DNS client of task 21 is to take the same guard. The panic message still reaches standard
      error, through the panic hook of the binary, and `manual/troubleshooting.md` says what it
      means. Drop the guard once a version of `h3` fails such a stream with an error. Tests: a DATA
      frame that declares 100 octets and carries 10, with the end after the client took them, and
      the control with the end sent with the octets; a second request that waits for its head on the
      same connection; a panic of another message. [about 80]

Notes for Zeus:

- 22 tasks: 2 of docs, 20 of code and tests. Of high risk: 2 (an ADR), 3 to 15, 17, 18 and 21. Each
  changes one of these: the queries that leave the server, the judgement of answers, the cache of
  denials, the QUIC endpoint, or the option of a client's address. Of medium risk: 1, 16, 19, 20
  and 22.
- Tasks land in groups where one adds a part and the next calls it: 4 and 5, then 7 and 8 turn the
  race on. 9 and 10, 11 to 13, and 15 to 17 follow the same pattern.
- Task 14 reads entries through the reader that `03-dns-client.md` task 3 moves into `core`. Where
  that task has not landed, task 14 extends the reader in `config`, and the move takes it with it.
- Task 21 needs the DNS client of feature 03. Where it has not landed, this task waits for it.
- The console needs tasks 3, 8, 10 and 13 for the Resolving and the Cache tabs, 14 and 17 for the
  forms of the forwarders field, 18 for the fixed network, and 20 for the picker. Task 11 changes
  the shape of `GET /api/cache`, which the Cache page reads.

## Testing

- **The wait of forwarders is their own.** A forwarder takes `forwarder_timeout_ms`, and the walk
  keeps `upstream_timeout_ms`.
- **A race judges before it wins.** A fast SERVFAIL, Bogus or rebinding answer loses to a slow good
  one, and leaves nothing of its answer in the cache.
- **A race spends one budget**, with or without a `Spend` from its caller.
- **A loser sends nothing after the win**, counts once, does not drain a live connection, and keeps
  its ID until its reply or the close of the connection. As built in task 23: the test of the
  settled loser holds the replies of both servers at a gate (`Scripted::gated`). The winner's opens
  once both servers heard their query, and the loser's after the settle. So the winner answers
  first under any load, as long as each reply comes within the timeout of the client, 1 second. The
  test counts with no sleep: where the race was settled, the reply of the loser has left before
  `next` is asked again, and where it was not, the race has run to its end. A settled race then
  waits a grace of 200 ms and counts again, which can only let a defect show. Each wait ends at 10
  seconds.
- **The query log names the reply that went out**, even where the path is full.
- **A route goes on past a failed pair**, to the upstreams that the pair did not ask.
- **Samples stay fresh.** A slow upstream that never wins gets its samples from exploration, and a
  silent member of a group with no sample sinks.
- **Background work sends no race and no group.**
- **The socket budget holds.** A race or a group with too few sockets runs with fewer.
- **The walk asks several servers at once**, inside its 64 queries, and books each loser once.
- **A bare denial lives only as long as the operator asks**, capped by `maximum_ttl`, never stale,
  never in a snapshot, never past a revision that lowers it, and an alias chain is still chased.
- **`tcp://` reuses its connection**, and `h3://` never falls back and keeps the bounds of DoH.
- **The fixed network replaces only an absent option**, the lookup reads the network that goes out,
  and today's identity keeps its bytes.
- **The catalog holds its rules and its bounds.**
- **Controls.** With every new setting at its default, a forward, a walk, a denial and an option of
  ECS behave as today.

Bounded fuzz runs: `pipeline` for task 7, and `snapshot_decode` for task 12, 60 seconds each. The
race and the group carry property tests of their accounting in tasks 5 and 9.

## References

- `02-forwarder-and-cache/01-upstream-client.md` - the client of a forwarder.
- `02-forwarder-and-cache/03-negative-caching.md` - the lifetime of a denial.
- `02-forwarder-and-cache/05-latency-based-selection.md` - the choice of an upstream, and the parked
  task of concurrent forwarding.
- `05-recursive-resolver/05-ns-selection.md` - the order of the name servers and the hedge.
- `05-recursive-resolver/08-ecs.md` - EDNS Client Subnet.
- `08-encrypted-transports/04-encrypted-forwarders.md` - the encrypted forms of a forwarder.
- `11-console-parity/02-allow-and-block-lists.md` - the catalog of lists, which this catalog
  follows.
- `11-console-parity/03-dns-client.md` - the reader of an entry and the DNS client.
- ADR-001, ADR-039, ADR-048, ADR-178 and ADR-179 in `00-project/02-decisions.md`.
- `tadoru-console/docs/07-parity/00-phase.md` - the forwarders field and the tabs of the DNS page.
- [RFC 2308](https://datatracker.ietf.org/doc/html/rfc2308), [RFC
  7766](https://datatracker.ietf.org/doc/html/rfc7766), [RFC
  7871](https://datatracker.ietf.org/doc/html/rfc7871), [RFC
  8484](https://datatracker.ietf.org/doc/html/rfc8484), [RFC
  9114](https://datatracker.ietf.org/doc/html/rfc9114) and [RFC
  9457](https://datatracker.ietf.org/doc/html/rfc9457).
