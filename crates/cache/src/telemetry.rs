//! Metric names for the cache.
//!
//! Same rules as the other telemetry modules: a name reads
//! `dns_<subsystem>_<name>_<unit>`, a counter ends in `_total`, and the `dns_`
//! prefix names the domain rather than this program. The names live here so a
//! typo cannot quietly create a second metric that looks like the first.

/// Lookups answered from the cache.
pub const HITS: &str = "dns_cache_hits_total";

/// Lookups that found nothing usable, an expired entry included.
///
/// The hit ratio is `hits / (hits + misses)`, and it is an exit criterion for
/// phase 02.
pub const MISSES: &str = "dns_cache_misses_total";

/// Names dropped to stay inside the memory bound.
///
/// A number that climbs steadily says the cache is too small for the traffic,
/// which is an operator's decision to make and needs the number to make it.
pub const EVICTIONS: &str = "dns_cache_evictions_total";

/// Answers that were served but not stored, labelled by the reason.
///
/// `too_large` means the name would have taken more than a sixteenth of a
/// shard. `not_wanted` means it had not been asked for as often as the entry it
/// would have displaced, which is the flood arriving and being turned away.
pub const REFUSED: &str = "dns_cache_refused_total";

/// Lookups answered by a negative entry, labelled by which kind: `nxdomain`,
/// `nodata`, or `failed`.
///
/// A subset of [`HITS`], counted apart because the three say different things.
/// A rising `failed` count is the first sign an upstream is unwell, and it is
/// not visible in a hit ratio that mixes it with real answers.
pub const NEGATIVE_HITS: &str = "dns_cache_negative_hits_total";

/// Resolution failures written to the cache. RFC 9520 section 3.2 requires
/// both the caching and the suppression; this counts the caching.
pub const FAILURES: &str = "dns_cache_failures_total";

/// Names held right now.
pub const ENTRIES: &str = "dns_cache_entries";

/// Answers served stale, labelled by `reason`: `waited` where the wait ended first, `failed` where
/// the refresh failed inside it, `held` where the failure recheck entry held the question, and
/// `refused` where no refresh started (`06-advanced-cache/01-serve-stale.md`). A stale answer
/// counts here alone, and not as a hit.
pub const STALE_SERVED: &str = "dns_cache_stale_served_total";

/// Refreshes, labelled by `trigger` and `outcome`. A plain miss is not counted here, because the
/// miss counter counts it. The outcome is `refreshed`, `failed` or `refused`.
pub const REFRESHES: &str = "dns_cache_refreshes_total";

/// Prefetches that did not start, labelled by `trigger` and `reason`: `limited` where the payer's
/// half of its budget is spent, `capacity` where the server's half is, `busy` where the table of
/// questions in flight is full, and `joined` where a flight for that question is open already
/// (`06-advanced-cache/02-prefetch.md`).
pub const PREFETCH_SKIPPED: &str = "dns_cache_prefetch_skipped_total";

/// Misses auto prefetch would have prevented: a miss whose chain reaches a positive, eligible link
/// past its time to live that a client asked for in its life. Counted while prefetch is on. The
/// measurement that decides whether auto prefetch is built reads it
/// (`06-advanced-cache/02-prefetch.md`).
pub const PREFETCH_LATE: &str = "dns_cache_prefetch_late_total";

/// Writes of the cache snapshot, labelled `outcome`: `written` or `failed`
/// (`06-advanced-cache/03-persistent-cache.md`).
pub const SNAPSHOT_WRITES: &str = "dns_cache_snapshot_writes_total";

/// The size of the last snapshot written, in bytes.
pub const SNAPSHOT_BYTES: &str = "dns_cache_snapshot_bytes";

/// Unix time of the last snapshot write that succeeded. A graph of it is how an operator sees a
/// disk that stopped taking writes.
pub const SNAPSHOT_LAST_WRITE: &str = "dns_cache_snapshot_last_write_timestamp_seconds";

/// Snapshots a load refused, labelled `reason`: one per kind of `SnapshotProblem`, `too_large`,
/// `clock_behind`, `identity` for a file another configuration wrote, and `anchors` for a file
/// written under other trust anchors.
pub const SNAPSHOT_REFUSED: &str = "dns_cache_snapshot_refused_total";

/// What a restore did, labelled `result`: `restored`, `expired`, `denial_dropped`,
/// `negative_dropped`, `not_admitted` and `flushed`. `negative_dropped` counts names, because
/// the load drops every name at or below a negative trust anchor whole.
pub const RESTORED: &str = "dns_cache_restored_total";

/// Flushes of the cache, labelled `reach`: [`REACH_NAME`], [`REACH_BELOW`] or [`REACH_ALL`]
/// (`06-advanced-cache/04-cache-api.md`). No label carries a name.
pub const FLUSHES: &str = "dns_cache_flushes_total";

/// What each flush removed, labelled `store`: [`STORE_ANSWERS`] counts names of the answer cache,
/// [`STORE_TAILORED`] tailored answers, [`STORE_DELEGATIONS`] zone cuts, [`STORE_LINKS`] the
/// links a chain of trust proved, and [`STORE_SPANS`] the zones of the span store. Apart from
/// [`EVICTIONS`], so that counter keeps meaning memory pressure.
pub const FLUSHED: &str = "dns_cache_flushed_total";

/// The `reach` of a flush of one name.
pub const REACH_NAME: &str = "name";
/// The `reach` of a flush of a name and every name below it.
pub const REACH_BELOW: &str = "below";
/// The `reach` of a flush of everything.
pub const REACH_ALL: &str = "all";

/// The `store` of the answer cache.
pub const STORE_ANSWERS: &str = "answers";
/// The `store` of the tailored answers.
pub const STORE_TAILORED: &str = "tailored";
/// The `store` of the zone cuts of the recursive mode.
pub const STORE_DELEGATIONS: &str = "delegations";

/// The label of the links a chain of trust proved, in [`FLUSHED`]
/// (`07-dnssec-validation/01-chain-of-trust.md`).
pub const STORE_LINKS: &str = "links";

/// The label of the zones of the span store, in [`FLUSHED`]
/// (`07-dnssec-validation/03-denial-of-existence.md`).
pub const STORE_SPANS: &str = "spans";

/// Bytes the entries and the shards' own tables account for.
///
/// The **accounted** number, which undercounts: it counts what the entries
/// point at and not the allocator's own overhead. `02-l1-cache.md` names it
/// apart from the resident bytes an operating system reports.
pub const BYTES: &str = "dns_cache_accounted_bytes";

/// Answers that the spans of proven denials made, labelled by `kind`: `nxdomain`, `nodata` or
/// `wildcard` (RFC 8198, `07-dnssec-validation/03-denial-of-existence.md`). Apart from [`HITS`],
/// because the answer cache held nothing under the name asked.
pub const SYNTHESIZED: &str = "dns_cache_synthesized_total";

/// Bytes the span store accounts for, apart from [`BYTES`]. The same accounted number, which
/// counts what the spans point at and not the allocator's own overhead.
pub const SPAN_BYTES: &str = "dns_cache_span_bytes";

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    const COUNTERS: &[&str] = &[
        HITS,
        MISSES,
        EVICTIONS,
        REFUSED,
        NEGATIVE_HITS,
        FAILURES,
        STALE_SERVED,
        REFRESHES,
        PREFETCH_SKIPPED,
        PREFETCH_LATE,
        SNAPSHOT_WRITES,
        SNAPSHOT_REFUSED,
        RESTORED,
        FLUSHES,
        FLUSHED,
        SYNTHESIZED,
    ];
    const ALL: &[&str] = &[
        HITS,
        MISSES,
        EVICTIONS,
        REFUSED,
        NEGATIVE_HITS,
        FAILURES,
        STALE_SERVED,
        REFRESHES,
        PREFETCH_SKIPPED,
        PREFETCH_LATE,
        SNAPSHOT_WRITES,
        SNAPSHOT_BYTES,
        SNAPSHOT_LAST_WRITE,
        SNAPSHOT_REFUSED,
        RESTORED,
        FLUSHES,
        FLUSHED,
        ENTRIES,
        BYTES,
        SYNTHESIZED,
        SPAN_BYTES,
    ];

    #[test]
    fn every_name_follows_the_convention() {
        for name in ALL {
            assert!(name.starts_with("dns_cache_"), "{name} lacks the prefix");
            assert!(
                name.chars().all(|c| c.is_ascii_lowercase() || c == '_'),
                "{name} is not lowercase with underscores"
            );
        }
        for name in COUNTERS {
            assert!(name.ends_with("_total"), "{name} is a counter");
        }
        // A gauge is a number that goes up and down, so it carries no `_total`.
        for name in [
            ENTRIES,
            BYTES,
            SNAPSHOT_BYTES,
            SNAPSHOT_LAST_WRITE,
            SPAN_BYTES,
        ] {
            assert!(!name.ends_with("_total"), "{name} is a gauge");
        }
    }

    /// Two metrics sharing a name silently add their values together, and the
    /// graph is then wrong rather than missing.
    #[test]
    fn no_two_metrics_share_a_name() {
        let mut seen = ALL.to_vec();
        seen.sort_unstable();
        let before = seen.len();
        seen.dedup();
        assert_eq!(seen.len(), before, "two metrics share a name");
    }

    /// These names go into dashboards, so they are asserted against literals.
    #[test]
    fn the_names_are_what_a_dashboard_expects() {
        assert_eq!(HITS, "dns_cache_hits_total");
        assert_eq!(MISSES, "dns_cache_misses_total");
        assert_eq!(EVICTIONS, "dns_cache_evictions_total");
        assert_eq!(REFUSED, "dns_cache_refused_total");
        assert_eq!(NEGATIVE_HITS, "dns_cache_negative_hits_total");
        assert_eq!(FAILURES, "dns_cache_failures_total");
        assert_eq!(ENTRIES, "dns_cache_entries");
        assert_eq!(BYTES, "dns_cache_accounted_bytes");
        assert_eq!(STALE_SERVED, "dns_cache_stale_served_total");
        assert_eq!(REFRESHES, "dns_cache_refreshes_total");
        assert_eq!(PREFETCH_SKIPPED, "dns_cache_prefetch_skipped_total");
        assert_eq!(PREFETCH_LATE, "dns_cache_prefetch_late_total");
        assert_eq!(SNAPSHOT_WRITES, "dns_cache_snapshot_writes_total");
        assert_eq!(SNAPSHOT_BYTES, "dns_cache_snapshot_bytes");
        assert_eq!(FLUSHES, "dns_cache_flushes_total");
        assert_eq!(FLUSHED, "dns_cache_flushed_total");
        assert_eq!(
            [REACH_NAME, REACH_BELOW, REACH_ALL],
            ["name", "below", "all"]
        );
        assert_eq!(
            [
                STORE_ANSWERS,
                STORE_TAILORED,
                STORE_DELEGATIONS,
                STORE_LINKS,
                STORE_SPANS
            ],
            ["answers", "tailored", "delegations", "links", "spans"]
        );
        assert_eq!(
            SNAPSHOT_LAST_WRITE,
            "dns_cache_snapshot_last_write_timestamp_seconds"
        );
        assert_eq!(SNAPSHOT_REFUSED, "dns_cache_snapshot_refused_total");
        assert_eq!(RESTORED, "dns_cache_restored_total");
        assert_eq!(SYNTHESIZED, "dns_cache_synthesized_total");
        assert_eq!(SPAN_BYTES, "dns_cache_span_bytes");
    }
}
