//! The NTA task: it publishes the active negative trust anchors, and flushes the tree of each entry
//! that starts or ends.
//!
//! The query path reads the published list alone. It never decides for itself whether an entry
//! stands. The task publishes the list at the start of the process, at each `until`, and at each
//! revision that adds, removes or changes an entry. Every 5 minutes, and once when the clock is
//! first trusted, it probes each active entry whose `probe` is on. An entry whose names validate
//! again is lifted: it ends before its `until`.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use metrics::gauge;
use pipeline::{DnsService, Probed, telemetry};
use tadoru_core::cached::Flush;
use tadoru_core::{Clock, ClockGate, NegativeAnchor, NegativeAnchors};
use tokio::task::{JoinError, JoinHandle};

/// The target of the log events of this module: its path in the crate `tadoru`.
const TARGET: &str = "tadoru::negative";

/// The longest the task sleeps while the clock is trusted. A wall clock that jumps forward past an
/// `until` ends the entry within this time. A jump backward that stays past the floor of the gate
/// starts an ended entry again, because `until` is a time on that clock. The probe runs at the same
/// interval, which BIND uses for the same test.
const EVERY: Duration = Duration::from_secs(5 * 60);

/// How often [`report`] samples the list that the task publishes.
const SAMPLED: Duration = Duration::from_secs(10);

/// How often the task reads the gate while the clock is not trusted, so the entries start within a
/// second of the witness. The clock task reads the witness at the same interval.
const UNTRUSTED: Duration = Duration::from_secs(1);

/// Publish the active entries of each revision into `published`, end each entry at its `until`,
/// and lift each entry that a probe finds fixed.
///
/// The lifts live in memory, so a restart forgets them. The task publishes them into `lifted` for
/// the health report, which reads them and never writes them. It stores them before it publishes
/// the active list, so for the time of the flushes the report can call an entry lifted that still
/// acts. The first round of probes starts
/// after the first publication, so a lifted entry acts again until that round ends. A round runs
/// beside the loop, so a slow probe does not hold back an `until` or a revision. A revision that
/// comes during a round drops the round and starts it again, because its lifts name the entries of
/// the older file.
///
/// The receiver is taken before the task starts, so a revision published between the spawn and
/// the first read still wakes it. The first pass reads the revision that is current then. The
/// flushes take the lock of each cache shard in turn, so they run on the blocking pool, as a flush
/// of the API does.
pub fn watch(
    service: DnsService,
    published: Arc<ArcSwap<NegativeAnchors>>,
    lifted: Arc<ArcSwap<HashSet<NegativeAnchor>>>,
    live: Arc<settings::Live>,
    clock: Arc<ClockGate>,
) {
    report(Arc::clone(&published), SAMPLED);
    let mut revisions = live.changed();
    tokio::spawn(async move {
        let mut lifts = HashSet::new();
        let mut due = Instant::now();
        let mut round: Option<JoinHandle<Vec<NegativeAnchor>>> = None;
        loop {
            let now = SystemTime::now();
            let file = live.snapshot().server.negative_anchors().clone();
            let state = clock.clock(now, Instant::now());
            kept(&mut lifts, &file);
            if **lifted.load() != lifts {
                lifted.store(Arc::new(lifts.clone()));
            }
            let (active, wake) = wanted(&file, state, now, &lifts);
            let (to, into) = (service.clone(), Arc::clone(&published));
            let probing = active.clone();
            if tokio::task::spawn_blocking(move || publish(&to, &into, active))
                .await
                .is_err()
            {
                tracing::error!(target: TARGET, "the NTA task failed a publication, and it tries again");
            }
            // No entry acts while the clock is not trusted, so there is nothing to probe.
            if state.grace() {
                due = Instant::now();
            } else if round.is_none() && Instant::now() >= due {
                due = Instant::now() + EVERY;
                round = Some(tokio::spawn(probe(service.clone(), probing)));
            }
            let wake = match state.grace() {
                true => wake,
                false => wake.min(due.saturating_duration_since(Instant::now())),
            };
            let woke = tokio::select! {
                () = tokio::time::sleep(wake) => Woke::Slept,
                changed = revisions.changed() => Woke::Revision(changed.is_ok()),
                done = finished(&mut round) => Woke::Round(done),
            };
            match woke {
                Woke::Slept => {}
                Woke::Revision(false) => {
                    tracing::info!(target: TARGET, "the NTA task stopped, because no revision can follow");
                    return;
                }
                Woke::Revision(true) => {
                    if let Some(stale) = round.take() {
                        stale.abort();
                        due = Instant::now();
                    }
                }
                Woke::Round(done) => {
                    round = None;
                    match done {
                        Ok(fixed) => lift(&mut lifts, fixed),
                        Err(error) if error.is_cancelled() => {}
                        Err(_) => tracing::error!(
                            target: TARGET,
                            "a round of probes of the negative trust anchors failed, and the \
                             entries stay"
                        ),
                    }
                }
            }
        }
    });
}

/// Write the length of the list in `published` into [`telemetry::NTA_ACTIVE`] at each tick of
/// `every`, which is [`SAMPLED`] outside the tests. The file holds a few entries, so the cast
/// loses nothing.
///
/// On a clock rather than at each publication, as the other gauges of the server are. The exporter
/// can start at a later revision, and a value written before it starts is lost.
#[allow(clippy::cast_precision_loss)]
fn report(published: Arc<ArcSwap<NegativeAnchors>>, every: Duration) {
    tokio::spawn(async move {
        let mut every = tokio::time::interval(every);
        loop {
            every.tick().await;
            gauge!(telemetry::NTA_ACTIVE).set(published.load().len() as f64);
        }
    });
}

/// What woke the task.
enum Woke {
    Slept,
    /// A revision, or `false` where no revision can follow.
    Revision(bool),
    Round(Result<Vec<NegativeAnchor>, JoinError>),
}

/// The end of the round of probes, and never where no round runs.
async fn finished(
    round: &mut Option<JoinHandle<Vec<NegativeAnchor>>>,
) -> Result<Vec<NegativeAnchor>, JoinError> {
    match round {
        Some(round) => round.await,
        None => std::future::pending().await,
    }
}

/// Probe each entry of `active` whose `probe` is on, one after another, and answer those that a
/// probe found fixed.
///
/// One probe asks up to nine questions at once: the walk and one per server. In turn rather than
/// all at once, a round stays inside that bound, whatever the count of entries. Each probe takes a
/// place for background work, so a server under load skips some of them until the next round. A
/// probe that finds the names still broken, or that gets no reply, keeps the entry.
async fn probe(service: DnsService, active: NegativeAnchors) -> Vec<NegativeAnchor> {
    let mut fixed = Vec::new();
    for entry in probed(&active) {
        let outcome = service.probe(entry.suffix()).await;
        match outcome {
            Probed::Fixed => fixed.push(entry.clone()),
            _ => {
                tracing::debug!(target: TARGET, suffix = %entry.suffix(), ?outcome, "a negative trust anchor stays")
            }
        }
    }
    fixed
}

/// Add the entries a round found fixed to `lifts`, with a log line for each.
fn lift(lifts: &mut HashSet<NegativeAnchor>, fixed: Vec<NegativeAnchor>) {
    for entry in fixed {
        tracing::info!(
            target: TARGET,
            suffix = %entry.suffix(),
            until = unix(entry.until()),
            "a probe found that the names under a negative trust anchor validate again, so it \
             is lifted"
        );
        lifts.insert(entry);
    }
}

/// The entries of `active` that a probe can lift: those whose `probe` is on.
fn probed(active: &NegativeAnchors) -> impl Iterator<Item = &NegativeAnchor> {
    active.iter().filter(|entry| entry.probe())
}

/// Keep each lift whose entry is still in `file`, as the file now writes it. A new note alone
/// keeps the lift, because it changes no answer. A new `until` or `probe` is a new entry, so an
/// operator arms a lifted entry again with a new `until`.
fn kept(lifts: &mut HashSet<NegativeAnchor>, file: &NegativeAnchors) {
    *lifts = file
        .iter()
        .filter(|entry| lifts.iter().any(|lift| same_effect(lift, entry)))
        .cloned()
        .collect();
}

/// The entries of `file` that act now, and how long the task sleeps before it reads them again.
///
/// None acts while the gate does not trust the clock. A board with no clock battery starts in
/// 1970, and then every `until` in the file is in the future. Where the grace policy applies, a
/// broken name fails as it does with no entry, which is the side a wrong clock must fail on. A
/// trusted clock sleeps until the earliest `until` of the active entries, and never longer than
/// [`EVERY`].
fn wanted(
    file: &NegativeAnchors,
    clock: Clock,
    now: SystemTime,
    lifts: &HashSet<NegativeAnchor>,
) -> (NegativeAnchors, Duration) {
    if clock.grace() {
        return (NegativeAnchors::default(), UNTRUSTED);
    }
    let active = file.active(now, lifts);
    let wake = active
        .iter()
        .map(|entry| entry.until().duration_since(now).unwrap_or_default())
        .fold(EVERY, Duration::min);
    (active, wake)
}

/// What one publication changed: the entries that started, and those that ended. An entry whose
/// `until` or `probe` a revision changed is in both, because a lift names the whole entry. A new
/// note alone is in neither, because it changes no answer.
#[derive(Debug, Default, PartialEq, Eq)]
struct Change {
    started: Vec<NegativeAnchor>,
    ended: Vec<NegativeAnchor>,
}

/// Whether two entries decide the same answers: all but the note.
fn same_effect(one: &NegativeAnchor, other: &NegativeAnchor) -> bool {
    one.suffix() == other.suffix() && one.until() == other.until() && one.probe() == other.probe()
}

/// Put `active` in force, with the flushes in the order each change needs: before and after the
/// publish at an end, after it alone at a start.
///
/// At an end, the tree holds Insecure entries that no proof stands behind. So the tree is flushed,
/// the list is published, and the tree is flushed again. A query before the publish still runs
/// under the entry, and the second flush removes what it stored. At a start, the tree holds the
/// failures from before. The list is published first and the tree is flushed after, so a query
/// between the two gets the failure it got a moment before. Each flush moves `Flushes`, so a
/// resolution in flight across the change stores nothing, apart from the short window each flush
/// has of its own (`tadoru_core::cached`).
///
/// Nothing is published where nothing changed. An entry written in another order in the file is
/// the same entry, and the longest match does not read the order. A list that differs only in a
/// note is published with no flush, so the published list holds the note the file holds.
fn publish(
    service: &DnsService,
    published: &ArcSwap<NegativeAnchors>,
    active: NegativeAnchors,
) -> Change {
    let before = published.load_full();
    let change = Change {
        started: active
            .iter()
            .filter(|entry| !before.iter().any(|old| same_effect(old, entry)))
            .cloned()
            .collect(),
        ended: before
            .iter()
            .filter(|old| !active.iter().any(|entry| same_effect(entry, old)))
            .cloned()
            .collect(),
    };
    if change.started.is_empty() && change.ended.is_empty() {
        if *before != active {
            published.store(Arc::new(active));
        }
        return change;
    }
    for entry in &change.ended {
        service.flush(&Flush::Below(entry.suffix().clone()));
    }
    published.store(Arc::new(active));
    // One flush per tree. A changed entry ends and starts at the same suffix.
    let mut trees = Vec::new();
    for entry in change.ended.iter().chain(&change.started) {
        if !trees.contains(&entry.suffix()) {
            trees.push(entry.suffix());
        }
    }
    for suffix in trees {
        service.flush(&Flush::Below(suffix.clone()));
    }
    for entry in &change.ended {
        tracing::info!(
            target: TARGET,
            suffix = %entry.suffix(),
            until = unix(entry.until()),
            "a negative trust anchor ended, so the names under it are validated again"
        );
    }
    let latest = SystemTime::now().checked_add(settings::server::Server::LONGEST_NEGATIVE_ANCHOR);
    for entry in &change.started {
        tracing::info!(
            target: TARGET,
            suffix = %entry.suffix(),
            until = unix(entry.until()),
            // No note: it is free text of the configuration, which the API shows.
            "a negative trust anchor started, so the names under it are not validated"
        );
        // The write path refuses such an entry. A start, a restore and a rollback do not, so an
        // entry written by hand before a start can run for longer.
        if latest.is_some_and(|latest| entry.until() > latest) {
            tracing::warn!(
                target: TARGET,
                suffix = %entry.suffix(),
                until = unix(entry.until()),
                "a negative trust anchor runs for more than 7 days, so a broken name stays out \
                 of validation for longer than a repair takes. Write an until within 7 days"
            );
        }
    }
    change
}

/// Seconds since 1970, for a log line. The file refuses a time before 1970.
fn unix(at: SystemTime) -> u64 {
    at.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use dns_proto::{Class, Name, RData, Record, RecordType, Ttl};
    use std::time::Instant;

    fn entry(suffix: &str, until: SystemTime) -> NegativeAnchor {
        NegativeAnchor::new(Name::from_text(suffix).unwrap(), until, None, true)
    }

    /// A service whose cache holds an A record at each name.
    fn filled(names: &[&str]) -> DnsService {
        let service = DnsService::new();
        for name in names {
            let set = tadoru_core::RecordSet::new(vec![Record {
                name: Name::from_text(name).unwrap(),
                class: Class::IN,
                ttl: Ttl::new(300).unwrap(),
                rdata: RData::A([192, 0, 2, 7].into()),
            }])
            .unwrap();
            service.cache().insert(
                service.cache_generation(),
                set,
                tadoru_core::Kept::UNCHECKED,
                Instant::now(),
            );
        }
        service
    }

    fn cached(service: &DnsService, name: &str) -> bool {
        let key = tadoru_core::CacheKey::new(
            Name::from_text(name).unwrap(),
            Class::IN,
            service.cache_generation(),
        );
        service
            .cache()
            .get(&key, RecordType::A, Instant::now())
            .is_some()
    }

    /// The task wakes at the earliest `until`, and at least every 5 minutes.
    #[test]
    fn the_task_wakes_at_the_next_until() {
        let now = UNIX_EPOCH + Duration::from_secs(1_000_000);
        let none = HashSet::new();
        let wake = |file: &NegativeAnchors| wanted(file, Clock::Synchronized, now, &none).1;
        assert_eq!(wake(&NegativeAnchors::default()), EVERY);
        let list = NegativeAnchors::new(vec![
            entry("a.example", now + Duration::from_secs(90)),
            entry("b.example", now + Duration::from_secs(30)),
        ]);
        assert_eq!(wake(&list), Duration::from_secs(30));
        let far = NegativeAnchors::new(vec![entry("a.example", now + 2 * EVERY)]);
        assert_eq!(wake(&far), EVERY);
        assert_eq!(
            wanted(&far, Clock::Assumed, now, &none).0,
            far,
            "an assumed clock is trusted"
        );
    }

    /// No entry acts while the gate does not trust the clock, and the task reads the gate again a
    /// second later. A clock in 1970 puts every `until` in the future, and that must not take a
    /// name out of validation.
    #[test]
    fn no_entry_acts_while_the_clock_is_not_trusted() {
        let now = UNIX_EPOCH + Duration::from_secs(60);
        let file = NegativeAnchors::new(vec![entry("broken.example", now + EVERY)]);
        for clock in [Clock::Wrong, Clock::Unconfirmed] {
            let (active, wake) = wanted(&file, clock, now, &HashSet::new());
            assert!(active.is_empty(), "{clock:?}");
            assert_eq!(wake, UNTRUSTED);
        }
    }

    /// A start publishes the entry and flushes its tree. The names beside it stay.
    #[test]
    fn a_start_publishes_and_flushes_the_tree() {
        let service = filled(&["www.broken.example", "fine.example"]);
        let published = ArcSwap::from_pointee(NegativeAnchors::default());
        let seen = service.flushes().seen();
        let until = SystemTime::now() + Duration::from_secs(3_600);
        let active = NegativeAnchors::new(vec![entry("broken.example", until)]);
        let change = publish(&service, &published, active.clone());
        assert_eq!(change.started, vec![entry("broken.example", until)]);
        assert!(change.ended.is_empty());
        assert_eq!(**published.load(), active);
        assert!(!cached(&service, "www.broken.example"));
        assert!(cached(&service, "fine.example"));
        assert!(
            service.flushes().since(seen),
            "the count of flushes moved, which a resolution in flight reads before it stores"
        );
    }

    /// An end publishes the list without the entry and flushes its tree, so no Insecure answer the
    /// entry stored outlives it.
    #[test]
    fn an_end_flushes_and_publishes() {
        let until = SystemTime::now() + Duration::from_secs(3_600);
        let service = filled(&["www.broken.example", "fine.example"]);
        let published =
            ArcSwap::from_pointee(NegativeAnchors::new(vec![entry("broken.example", until)]));
        let change = publish(&service, &published, NegativeAnchors::default());
        assert_eq!(change.ended, vec![entry("broken.example", until)]);
        assert!(published.load().is_empty());
        assert!(!cached(&service, "www.broken.example"));
        assert!(cached(&service, "fine.example"));
    }

    /// A revision that changes the `until` of an entry ends the old entry and starts the new one.
    /// The same list again changes nothing and flushes nothing.
    #[test]
    fn a_changed_entry_ends_and_starts_and_the_same_list_does_nothing() {
        let first = SystemTime::now() + Duration::from_secs(3_600);
        let later = first + Duration::from_secs(3_600);
        let service = DnsService::new();
        let published = ArcSwap::from_pointee(NegativeAnchors::new(vec![
            entry("broken.example", first),
            entry("other.example", first),
        ]));
        let active = NegativeAnchors::new(vec![
            entry("other.example", first),
            entry("broken.example", later),
        ]);
        let change = publish(&service, &published, active.clone());
        assert_eq!(change.ended, vec![entry("broken.example", first)]);
        assert_eq!(change.started, vec![entry("broken.example", later)]);

        let seen = service.flushes().seen();
        let same = publish(&service, &published, active);
        assert_eq!(same, Change::default());
        assert!(!service.flushes().since(seen));
    }

    /// A new note alone is published and flushes nothing, because it changes no answer.
    #[test]
    fn a_new_note_is_published_with_no_flush() {
        let until = SystemTime::now() + Duration::from_secs(3_600);
        let service = filled(&["www.broken.example"]);
        let published =
            ArcSwap::from_pointee(NegativeAnchors::new(vec![entry("broken.example", until)]));
        let noted = NegativeAnchors::new(vec![NegativeAnchor::new(
            Name::from_text("broken.example").unwrap(),
            until,
            Some("DS at the parent matches no key".to_owned()),
            true,
        )]);
        let seen = service.flushes().seen();
        assert_eq!(
            publish(&service, &published, noted.clone()),
            Change::default()
        );
        assert_eq!(**published.load(), noted);
        assert!(!service.flushes().since(seen));
        assert!(cached(&service, "www.broken.example"));
    }

    /// A lifted entry does not act, and the task does not wake for its `until`. The entries beside
    /// it act as before.
    #[test]
    fn a_lifted_entry_does_not_act() {
        let now = UNIX_EPOCH + Duration::from_secs(1_000_000);
        let lifted = entry("fixed.example", now + Duration::from_secs(30));
        let other = entry("broken.example", now + Duration::from_secs(90));
        let file = NegativeAnchors::new(vec![lifted.clone(), other.clone()]);
        let lifts = HashSet::from([lifted]);
        let (active, wake) = wanted(&file, Clock::Synchronized, now, &lifts);
        assert_eq!(active, NegativeAnchors::new(vec![other]));
        assert_eq!(wake, Duration::from_secs(90));
    }

    /// A lift lasts while its entry stays in the file. A new `until` is a new entry, so it acts
    /// again.
    #[test]
    fn a_new_until_arms_a_lifted_entry_again() {
        let now = UNIX_EPOCH + Duration::from_secs(1_000_000);
        let first = entry("fixed.example", now + EVERY);
        let mut lifts = HashSet::from([first.clone()]);
        kept(&mut lifts, &NegativeAnchors::new(vec![first.clone()]));
        assert_eq!(lifts.len(), 1, "the entry is still in the file");

        let later = entry("fixed.example", now + 2 * EVERY);
        let file = NegativeAnchors::new(vec![later.clone()]);
        kept(&mut lifts, &file);
        assert!(lifts.is_empty());
        assert_eq!(
            wanted(&file, Clock::Synchronized, now, &lifts).0,
            NegativeAnchors::new(vec![later])
        );
    }

    /// A new note alone keeps the lift, so the entry does not act again and its tree is not
    /// flushed. The lift now names the entry with its new note.
    #[test]
    fn a_new_note_keeps_the_lift() {
        let now = UNIX_EPOCH + Duration::from_secs(1_000_000);
        let lifted = entry("fixed.example", now + EVERY);
        let noted = NegativeAnchor::new(
            lifted.suffix().clone(),
            lifted.until(),
            Some("the DS is fixed".to_owned()),
            true,
        );
        let mut lifts = HashSet::from([lifted]);
        let file = NegativeAnchors::new(vec![noted.clone()]);
        kept(&mut lifts, &file);
        assert_eq!(lifts, HashSet::from([noted]));
        assert!(wanted(&file, Clock::Synchronized, now, &lifts).0.is_empty());
    }

    /// An entry with `probe = false` is never probed, so it acts until its `until`.
    #[test]
    fn probe_false_is_never_probed() {
        let until = SystemTime::now() + EVERY;
        let kept = NegativeAnchor::new(Name::from_text("www.example").unwrap(), until, None, false);
        let active = NegativeAnchors::new(vec![kept, entry("broken.example", until)]);
        let suffixes: Vec<String> = probed(&active)
            .map(|entry| entry.suffix().to_string())
            .collect();
        assert_eq!(suffixes, ["broken.example."]);
    }

    /// The sampler reads the published list at each tick, so the gauge follows each publication
    /// up and down.
    ///
    /// A plain test rather than `#[tokio::test]`, because the recorder is installed for this
    /// thread and the runtime has to run inside it.
    #[test]
    fn the_gauge_follows_the_published_list() {
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime");
        let published: Arc<ArcSwap<NegativeAnchors>> = Arc::default();
        let until = SystemTime::now() + EVERY;
        let two = NegativeAnchors::new(vec![
            entry("one.example", until),
            entry("two.example", until),
        ]);
        let tick = Duration::from_millis(10);
        metrics::with_local_recorder(&recorder, || {
            runtime.block_on(async {
                report(Arc::clone(&published), tick);
                for (list, gauge) in [
                    (NegativeAnchors::default(), "dns_nta_active 0"),
                    (two, "dns_nta_active 2"),
                    (NegativeAnchors::default(), "dns_nta_active 0"),
                ] {
                    published.store(Arc::new(list));
                    tokio::time::sleep(tick * 5).await;
                    let text = handle.render();
                    assert!(text.contains(gauge), "{text}");
                }
            });
        });
    }

    /// A service with no upstream skips each probe, so a round lifts nothing.
    #[tokio::test]
    async fn a_round_with_nothing_to_ask_lifts_nothing() {
        let active = NegativeAnchors::new(vec![entry("broken.example", SystemTime::now() + EVERY)]);
        assert!(probe(DnsService::new(), active).await.is_empty());
    }
}
