# Statistics

## What

Hourly aggregates built from the query log: how many queries, how many were
blocked, how many the cache answered, the busiest clients and the most-asked
domains. Kept longer than the rows they come from, and served as endpoints a
dashboard can draw.

## Why

The query log answers questions about one client or one name. The questions
people actually open a dashboard for are about all of them at once, and
answering those from the raw rows means scanning a month of them every time
somebody refreshes a page.

Aggregates also outlive their source. The rows are pruned at 30 days, and "how
much did this network grow this year" needs something that is not pruned with
them. An hourly bucket is a few hundred bytes, so a year of them is smaller than
a day of rows.

## Spec

No RFC.

### The buckets

One row per hour per counted thing:

| Table            | Key                        | Holds                          |
| ---------------- | -------------------------- | ------------------------------ |
| `stats_hourly`   | hour                       | Totals: queries, blocked, cached, failed, and the latency percentiles |
| `stats_clients`  | hour, client               | Queries and blocked, per client |
| `stats_domains`  | hour, domain               | Queries and blocked, per domain |

The hour is the truncated timestamp, so a bucket is addressable rather than
found by a range.

### Aggregation is a job, not a trigger

A task runs every five minutes and folds the rows since the last watermark into
buckets. It is idempotent: running it twice over one range produces the same
buckets, because it writes with an upsert keyed by the bucket.

Not a trigger on insert, for the reason `11-query-log.md` gives about pruning:
an insert on the query path must be one insert.

The watermark is stored, so a restart resumes rather than rebuilding.

### The top lists are bounded per bucket

`stats_domains` keeps the top 1000 domains of each hour and one `other` row
carrying the rest. A network asking for a hundred thousand distinct names in an
hour otherwise produces a hundred thousand rows an hour, which is the query log
again with extra steps.

The `other` row is what keeps the totals correct. Without it the top list sums
to less than the total and every percentage on the dashboard is wrong.

### Retention: buckets outlive rows

| Data            | Kept        |
| --------------- | ----------- |
| Query log rows  | 30 days     |
| Hourly buckets  | 400 days    |

400 rather than 365, so a year-on-year comparison has both ends.

### Latency is percentiles, not an average

The 50th, 95th and 99th, computed per bucket. An average latency hides exactly
the thing an operator is looking for: a small number of very slow answers is
what a person notices, and it barely moves a mean.

### Prometheus is not this

`/metrics` reports what is happening now: counters and gauges, scraped every few
seconds, held in memory. These aggregates are what happened, on disk, queried by
range.

The two are not alternatives and neither replaces the other. The metrics have no
history and the aggregates have no immediacy.

## Design

Crate: `state` for the tables and the job, `api` for the endpoints.

```rust
impl TelemetryStore {
    /// Fold rows since the watermark into buckets. Idempotent.
    pub fn aggregate(&self, until: Timestamp) -> Result<Folded, StoreError>;

    pub fn hourly(&self, from: Timestamp, to: Timestamp)
        -> Result<Vec<HourlyBucket>, StoreError>;
    pub fn top_domains(&self, from: Timestamp, to: Timestamp, limit: usize)
        -> Result<Vec<Ranked>, StoreError>;
}
```

`aggregate` runs on the writer task, because it writes. The queries run on the
read-only connection.

### The endpoints answer a range, not a page

`GET /api/v1/stats/hourly?from=&to=` and `/stats/top?kind=domains&from=&to=`.
A dashboard asks for a window and draws it; there is no cursor, because the
answer to a window is bounded by the window.

### What a dashboard needs, and what it does not get

Totals, the three percentiles, and the top lists. Not a live stream: a dashboard
that wants live numbers scrapes `/metrics`, and adding a socket here would be a
second way to do a thing that already works.

## Tasks

- [ ] `stats_hourly`, `stats_clients`, `stats_domains`, and the watermark.
- [ ] The aggregation job, every five minutes, idempotent, resuming from the
      watermark.
- [ ] Top 1000 per bucket, with an `other` row carrying the remainder.
- [ ] Latency percentiles per bucket: 50th, 95th, 99th.
- [ ] Retention: 400 days for buckets, on the same timer as the row pruning.
- [ ] Skip the client and domain aggregates when `12-privacy-levels.md` says the
      value is not stored.
- [ ] `GET /stats/hourly` and `GET /stats/top`.
- [ ] Aggregate on the writer task; query on the read-only connection.

## Testing

- **Running the job twice produces the same buckets.** This is the idempotence
  that lets it resume after a crash.
- **A restart resumes from the watermark**, and does not rebuild.
- **The `other` row makes the totals add up.** Feed 2000 distinct domains into
  one hour and assert the top list plus `other` equals the bucket total.
- **Percentiles are right** against a known distribution, including the case
  where one bucket holds one query.
- **Buckets outlive rows.** Prune the rows and assert the buckets are still
  answerable.
- **With names not stored, no domain aggregate is built**, rather than one built
  from older rows.
- **A range query over a year** answers from buckets and does not touch the rows
  table.

## References

- `11-query-log.md` - the rows these are folded from.
- `12-privacy-levels.md` - what is not aggregated.
- `08-state-stores.md` - the two connections and which task writes.
- `01-wire-format-and-transports/09-observability-skeleton.md` - the metrics
  these do not replace.
