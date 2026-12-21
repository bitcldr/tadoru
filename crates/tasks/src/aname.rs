//! The flattening task: it looks up the targets of each ANAME owner and keeps the set of its
//! addresses in [`pipeline::flattened::Flattened`].
//!
//! One task holds a timer per owner. A lookup asks for A and AAAA of each target through the query
//! path, as the server itself, and joins the addresses of all targets into one set. The set is
//! fresh for its lifetime, and the next lookup is due at nine tenths of it. A failed lookup marks
//! the set failed and tries again after 30 seconds, then after a time that doubles up to five
//! minutes. A set past its stale limit answers nothing. A query never waits for any of this: it
//! reads the last set.
//!
//! The task keeps one rule about revisions: every running lookup started from the owners of the
//! revision that the task follows. A new revision ends every running lookup, and every owner is
//! looked up again at once, with its set kept until that lookup ends.
//!
//! The task publishes where each owner stands, for `GET /api/zones/{id}`
//! (`tadoru_core::AnameReport`): at each revision that it follows, and at each sample of
//! `dns_aname_sets`, so the route and the gauge agree.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use tokio::task::{AbortHandle, Id, JoinError, JoinSet};

use dns_proto::{Name, RData, Rcode, Record, RecordType, Ttl};
use metrics::{counter, gauge};
use pipeline::flattened::{Fence, FlatSet, OwnerKey, State, chain, lifetime_of, on_chain};
use pipeline::{DnsService, Lookup, telemetry};
use tadoru_core::Revision;
use zone::AnameOwner;

/// The target of the log events of this module: its path in the crate `tadoru`.
const TARGET: &str = "tadoru::aname";

/// The shortest wait after a lookup that read a set, as after a set of lifetime zero.
const SHORTEST_READ_WAIT: Duration = Duration::from_secs(1);

/// The longest wait after a lookup that read a set.
const LONGEST_READ_WAIT: Duration = Duration::from_secs(3_600);

/// The first wait after a failed lookup. It doubles after each failure in a row.
const FIRST_FAILURE_WAIT: Duration = Duration::from_secs(30);

/// The longest wait after a failed lookup.
const LONGEST_FAILURE_WAIT: Duration = Duration::from_secs(300);

/// The first wait after a skipped lookup, one that found no place in the background budget. It
/// doubles after each skip in a row, so a server under load gets fewer lookups, not more.
const FIRST_SKIP_WAIT: Duration = Duration::from_secs(1);

/// The longest wait after a skipped lookup.
const LONGEST_SKIP_WAIT: Duration = Duration::from_secs(30);

/// How often the task samples the state of the sets into `dns_aname_sets`, as the binary samples
/// the size of the cache.
const REPORT_EVERY: Duration = Duration::from_secs(10);

/// How many lookups the task keeps in flight at once, each for one owner. A lookup that asks
/// outside also takes a place of the background budget, so this bounds the tasks, not the load.
const IN_FLIGHT: usize = 16;

/// Start the task. It follows the owners of the revision in force at each turn, so a revision that
/// adds an owner starts its lookup at once, and one that takes an owner away drops its set. It
/// publishes where each owner stands into `published`.
pub fn watch(
    service: DnsService,
    live: Arc<settings::Live>,
    published: Arc<arc_swap::ArcSwap<tadoru_core::AnameReport>>,
) {
    let mut revisions = live.changed();
    tokio::spawn(async move {
        let mut task = Task {
            published,
            ..Task::default()
        };
        let mut report = tokio::time::interval(REPORT_EVERY);
        loop {
            task.follow(&service, Instant::now());
            task.start_due(&service, Instant::now());
            let wake = task.next_wake();
            let slept = async {
                match wake {
                    Some(wake) => {
                        tokio::time::sleep_until(tokio::time::Instant::from_std(wake)).await;
                    }
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                () = slept => {}
                Some(joined) = task.running.join_next_with_id(), if !task.running.is_empty() => {
                    task.joined(&service, joined);
                }
                // The owners of the revision in force, also where the tick wins over the signal of
                // a new revision.
                _ = report.tick() => {
                    task.follow(&service, Instant::now());
                    task.report(&service, Instant::now());
                }
                changed = revisions.changed() => {
                    if changed.is_err() {
                        tracing::info!(target: TARGET, "the flattening task stopped: no revision can follow");
                        return;
                    }
                }
            }
        }
    });
}

/// What the task holds: the owners of the revision it follows, and the lookups that run.
#[derive(Debug, Default)]
struct Task {
    /// The revision the owners came from, or `None` before the first read.
    revision: Option<Revision>,
    owners: HashMap<OwnerKey, Owner>,
    running: JoinSet<Outcome>,
    /// The owner of each lookup, the revision it started from, and the handle that ends it, until
    /// the lookup is joined. A lookup that a revision ended stays here until then, so a panic still
    /// names its owner, and it no longer counts as running.
    lookups: HashMap<Id, (Started, AbortHandle)>,
    /// Where each owner stands, for the API, which [`Task::report`] writes.
    published: Arc<arc_swap::ArcSwap<tadoru_core::AnameReport>>,
    /// The latest wall time that the task published, a sample or a success, so a clock that steps
    /// back moves no time of the report back. Apart from the time of each success, which a reset
    /// clears, so a success after a reset and a step back still starts here. Review found the floor
    /// cleared with the success.
    wall: Option<SystemTime>,
    /// The wall clock the task reads, which a test steps back.
    clock: WallClock,
}

/// The wall clock of the task: the clock of the system, or one that a test sets.
#[derive(Debug, Clone, Copy)]
struct WallClock(fn() -> SystemTime);

impl Default for WallClock {
    fn default() -> Self {
        Self(SystemTime::now)
    }
}

/// `now`, or `last` where the clock stepped back behind it, so a time that the task publishes
/// never moves back.
fn not_before(last: Option<SystemTime>, now: SystemTime) -> SystemTime {
    last.map_or(now, |last| last.max(now))
}

/// Which owner a running lookup belongs to, the revision of the owners it started from, and the
/// fence of the sets that it started under, which its set must find unmoved.
#[derive(Debug, Clone)]
struct Started {
    key: OwnerKey,
    revision: Revision,
    fence: Fence,
}

impl Task {
    /// Follow the owners of the revision in force. Under the revision that the task follows, this
    /// reads one number and returns.
    ///
    /// A new revision ends every running lookup, and every owner is due again at once. Each of
    /// those lookups started from the owners of an older revision, so `finish` drops what it finds:
    /// ending it at once frees one of the lookups in flight for a lookup that counts. A new owner
    /// gets a slot in `Flattened` and is due at once. An owner whose ANAME records changed starts
    /// again with no set, because the set of the old targets is no answer for the new ones. An
    /// owner that is gone loses its slot.
    fn follow(&mut self, service: &DnsService, now: Instant) {
        if self.revision == Some(service.revision()) {
            return;
        }
        let (revision, current) = service.aname_owners();
        // Revisions that the task did not see one by one can have changed the targets of an owner
        // and changed them back, so an owner that looks kept starts again with no success. Review
        // found the time of a success kept across such a change.
        let skipped = self
            .revision
            .is_some_and(|before| revision != before.value().saturating_add(1));
        self.revision = Some(revision);
        for (_, handle) in self.lookups.values() {
            handle.abort();
        }
        let flattened = service.flattened();
        let current: HashMap<OwnerKey, AnameOwner> = current
            .into_iter()
            .map(|(zone, aname)| (OwnerKey::new(zone, aname.name().clone()), aname))
            .collect();
        self.owners.retain(|key, owner| match current.get(key) {
            Some(aname) if *aname == owner.aname => true,
            _ => {
                flattened.remove(key);
                false
            }
        });
        // Every owner is due at once, and keeps its set until its lookup ends. A route of a target
        // can differ under the new revision, and its reload can have dropped the set. A revision is
        // an edit of the operator, so a lookup per owner is cheap.
        for owner in self.owners.values_mut() {
            owner.due = now;
            if skipped {
                owner.succeeded = None;
            }
        }
        for (key, aname) in current {
            if let Entry::Vacant(vacant) = self.owners.entry(key) {
                flattened.add(vacant.key().clone());
                vacant.insert(Owner::new(aname, now));
            }
        }
        // The owners of the new revision, so the API and the gauge name a new owner and drop a
        // gone one at once rather than at the next sample.
        self.report(service, now);
    }

    /// The lookups that started from the owners of the revision that the task follows. A lookup
    /// of an older revision was ended, and only waits to be joined.
    fn running(&self) -> impl Iterator<Item = &Started> {
        self.lookups
            .values()
            .map(|(started, _)| started)
            .filter(|started| Some(started.revision) == self.revision)
    }

    /// Whether a lookup of `key` runs now.
    fn runs(&self, key: &OwnerKey) -> bool {
        self.running().any(|started| started.key == *key)
    }

    /// How many lookups run now.
    fn in_flight(&self) -> usize {
        self.running().count()
    }

    /// Start the lookup of each owner that is due and does not run, the earliest first, while fewer
    /// than [`IN_FLIGHT`] run.
    fn start_due(&mut self, service: &DnsService, now: Instant) {
        let Some(revision) = self.revision else {
            return;
        };
        let mut due: Vec<(Instant, OwnerKey)> = self
            .owners
            .iter()
            .filter(|(key, owner)| owner.due <= now && !self.runs(key))
            .map(|(key, owner)| (owner.due, key.clone()))
            .collect();
        due.sort_by_key(|(due, _)| *due);
        for (_, key) in due {
            if self.in_flight() >= IN_FLIGHT {
                return;
            }
            let Some(owner) = self.owners.get(&key) else {
                continue;
            };
            let fence = service.flattened().fence();
            let service = service.clone();
            let aname = owner.aname.clone();
            let lookup = key.clone();
            let handle = self
                .running
                .spawn(async move { flatten(&service, &lookup, &aname).await });
            self.lookups.insert(
                handle.id(),
                (
                    Started {
                        key,
                        revision,
                        fence,
                    },
                    handle,
                ),
            );
        }
    }

    /// When the task wakes to start a lookup: the earliest due owner that does not run. With
    /// [`IN_FLIGHT`] lookups in flight, never: a due owner then waits for a lookup to end rather
    /// than for its time, which has passed, or the loop would turn without rest.
    fn next_wake(&self) -> Option<Instant> {
        if self.in_flight() >= IN_FLIGHT {
            return None;
        }
        self.owners
            .iter()
            .filter(|(key, _)| !self.runs(key))
            .map(|(_, owner)| owner.due)
            .min()
    }

    /// Set `dns_aname_sets`, and publish the report for the API, from one sample: the owners of the
    /// revision that the task follows, by the state of their set at `now`, and when a lookup last
    /// wrote each. A set past its stale limit answers nothing, so it counts as missing. Review
    /// found the gauge and the report read from two samples.
    fn report(&mut self, service: &DnsService, now: Instant) {
        let flattened = service.flattened();
        let sampled = not_before(self.wall, (self.clock.0)());
        self.wall = Some(sampled);
        let (mut fresh, mut stale, mut missing) = (0_u32, 0_u32, 0_u32);
        let mut owners = HashMap::with_capacity(self.owners.len());
        for (key, owner) in &self.owners {
            let state = match flattened.get(key).and_then(|set| set.state_at(now)) {
                Some(State::Fresh) => {
                    fresh += 1;
                    tadoru_core::AnameSetState::Fresh
                }
                Some(State::Stale) => {
                    stale += 1;
                    tadoru_core::AnameSetState::Stale
                }
                None => {
                    missing += 1;
                    tadoru_core::AnameSetState::Missing
                }
            };
            let report = tadoru_core::AnameOwnerReport {
                state,
                succeeded: owner.succeeded.map(|at| at.min(sampled)),
            };
            owners.insert(
                (key.zone().as_str().to_owned(), owner.aname.name().clone()),
                report,
            );
        }
        for (state, count) in [
            (Some(State::Fresh), fresh),
            (Some(State::Stale), stale),
            (None, missing),
        ] {
            let state = State::label(state);
            gauge!(telemetry::ANAME_SETS, "state" => state).set(f64::from(count));
        }
        self.published.store(Arc::new(tadoru_core::AnameReport {
            revision: self.revision.unwrap_or_default(),
            sampled: Some(sampled),
            owners,
        }));
    }

    /// Take a lookup that the set of running lookups gave back: settle it, and forget it in any
    /// case. A lookup that a revision ended leaves nothing to settle.
    ///
    /// A lookup that panicked is a bug, so each one logs an error with its owner, also one that a
    /// revision ended. Its owner counts it as a failed lookup, so it keeps its set as stale and
    /// tries again after its wait. A revision that came while the lookup ran ends it here, before
    /// it writes.
    fn joined(&mut self, service: &DnsService, joined: Result<(Id, Outcome), JoinError>) {
        let (id, outcome) = match joined {
            Ok(ended) => ended,
            Err(error) if error.is_cancelled() => {
                self.lookups.remove(&error.id());
                return;
            }
            Err(error) => {
                let owner = self
                    .lookups
                    .get(&error.id())
                    .map(|(started, _)| started.key.to_string())
                    .unwrap_or_default();
                tracing::error!(target: TARGET, error = %crate::ended(&error), %owner, "a lookup of the flattening task panicked");
                (error.id(), Outcome::Failed(Failure::Panicked))
            }
        };
        self.follow(service, Instant::now());
        if let Some((started, _)) = self.lookups.remove(&id) {
            self.finish(service, &started, outcome, Instant::now());
        }
    }

    /// Settle a lookup that ended with `outcome`. A lookup that started from the owners of an
    /// older revision writes nothing. `follow` ends each such lookup, and it stays in the map of
    /// lookups until it is joined, so this check holds the rule for one that ended before the
    /// abort reached it.
    fn finish(&mut self, service: &DnsService, started: &Started, outcome: Outcome, now: Instant) {
        if self.revision != Some(started.revision) {
            return;
        }
        if let Some(owner) = self.owners.get_mut(&started.key) {
            let wrote = owner.settle(
                service,
                &started.key,
                (started.revision, started.fence),
                outcome,
                now,
            );
            // The time of the success, at the floor of every time the task published.
            if wrote {
                let at = not_before(self.wall, (self.clock.0)());
                self.wall = Some(at);
                owner.succeeded = Some(at);
            }
        }
    }
}

/// What the task holds for one owner between two lookups. The set itself is in the map that
/// queries read, and nowhere else.
#[derive(Debug, Clone)]
struct Owner {
    /// The ANAME records of the owner, as the revision that the task follows holds them.
    aname: AnameOwner,
    /// When the next lookup is due.
    due: Instant,
    /// How many lookups in a row failed.
    failures: u32,
    /// Whether the failures in a row logged their warning. A panic logs an error of its own, so
    /// the first failure of a target after it still warns.
    warned: bool,
    /// How many lookups in a row were skipped.
    skips: u32,
    /// When a lookup last wrote the set of the owner, since the task took it up. The API reads it
    /// as the time of the last success.
    succeeded: Option<SystemTime>,
}

impl Owner {
    /// An owner the task has not looked up yet, due at once.
    fn new(aname: AnameOwner, now: Instant) -> Self {
        Self {
            aname,
            due: now,
            failures: 0,
            warned: false,
            skips: 0,
            succeeded: None,
        }
    }

    /// Write what one lookup of `revision` found, count it, and set the time of the next one. The
    /// lookup started under `fence`.
    ///
    /// A lookup of a revision other than the one that the last reload handed over counts nothing
    /// and writes nothing, as a lookup that a revision ended. `Flattened` would refuse its set, and
    /// its lifetime or its failure says nothing of the new revision, so the next lookup is due at
    /// once. The task follows the new revision first. A set read across a publish of zones is
    /// refused the same way, by the fence, and its next lookup is due at once.
    ///
    /// A lookup that a rule of the owner's zone refused drops the set, rather than keep it as a
    /// failed one: the last set came from a chain that the rule refuses now as well.
    ///
    /// The first failed lookup of a streak logs a warning, and the first lookup that reads a set
    /// after one logs that the owner recovered. A revision looks every owner up again at once, so a
    /// line per failed lookup would log every broken owner at each edit.
    fn settle(
        &mut self,
        service: &DnsService,
        key: &OwnerKey,
        (revision, fence): (Revision, Fence),
        outcome: Outcome,
        now: Instant,
    ) -> bool {
        let flattened = service.flattened();
        match outcome {
            Outcome::Read { set, read_at } => {
                // From the read, as the lifetime of the set counts. A lookup that ends later than
                // that starts the next one at once.
                let left = set.expires().saturating_duration_since(read_at);
                let due = (read_at + wait_after_read(left)).max(now);
                // The owner left the map, a reload handed over another revision, or a publish of
                // zones moved the fence: the set stays out and counts nothing.
                if revision != flattened.revision() || !flattened.insert_read(key, fence, set) {
                    self.due = now;
                    return false;
                }
                counter!(telemetry::ANAME_REFRESHES, "result" => "ok").increment(1);
                if self.failures > 0 {
                    tracing::info!(
                        target: TARGET,
                        owner = %self.aname.name(),
                        failed = self.failures,
                        "the lookups of an ANAME owner read its targets again"
                    );
                }
                self.failures = 0;
                self.warned = false;
                self.skips = 0;
                self.due = due;
                true
            }
            Outcome::Failed(failure) => {
                // The map marks the set failed, or drops it for a refusal by a rule, or refuses
                // the failure as it refuses a set.
                let taken = match failure {
                    Failure::Forbidden { .. } => flattened.forbid(key, revision),
                    _ => flattened.fail(key, revision, now),
                };
                if !taken {
                    self.due = now;
                    return false;
                }
                counter!(telemetry::ANAME_REFRESHES, "result" => "failed").increment(1);
                if !self.warned {
                    self.warned = failure.warn(self.aname.name());
                }
                self.failures = self.failures.saturating_add(1);
                self.skips = 0;
                self.due = now + wait_after_failure(self.failures);
                false
            }
            Outcome::Skipped => {
                // Nothing to write, so the check of the revision stands alone.
                if flattened.revision() != revision {
                    self.due = now;
                    return false;
                }
                counter!(telemetry::ANAME_REFRESHES, "result" => "skipped").increment(1);
                self.skips = self.skips.saturating_add(1);
                self.due = now + wait_after_skip(self.skips);
                false
            }
        }
    }
}

/// What the lookups of one owner found.
#[derive(Debug)]
enum Outcome {
    /// Every target answered, and this is the set of all their addresses, with the time of its
    /// read, the moment its last answer arrived.
    Read { set: FlatSet, read_at: Instant },
    /// A target failed. A partial set would hide the failure of the rest, so the whole lookup
    /// fails.
    Failed(Failure),
    /// One of the questions found no place for background work or a full table of questions in
    /// flight, so the lookup stopped there and read no set.
    Skipped,
}

/// Why a lookup failed, for the warning that the first failure of a streak logs.
#[derive(Debug)]
enum Failure {
    /// A target answered with a code other than NOERROR: one that does not exist, or one that
    /// failed to resolve.
    Answered {
        target: Name<'static>,
        qtype: RecordType,
        rcode: Rcode,
    },
    /// The chain of a target broke a rule of the zone of its owner
    /// ([`DnsService::flatten_lookup_of`]): it reached a narrower zone, or a `[[forward]]` or a stub
    /// that not every client of the owner's zone may resolve.
    Forbidden {
        target: Name<'static>,
        qtype: RecordType,
        rule: pipeline::Forbidden,
    },
    /// The lookup panicked, which is a bug. The task logs each panic as an error with its owner
    /// when the lookup ends, so the warning of a streak adds nothing.
    Panicked,
}

impl Failure {
    /// Log that the lookups of `owner` started to fail, and why, and say whether it logged.
    fn warn(&self, owner: &Name<'static>) -> bool {
        match self {
            Self::Answered {
                target,
                qtype,
                rcode,
            } => {
                tracing::warn!(
                    target: TARGET,
                    %owner,
                    %target,
                    %qtype,
                    reason = %rcode,
                    "the lookup of an ANAME target failed"
                );
                true
            }
            Self::Forbidden {
                target,
                qtype,
                rule,
            } => {
                tracing::warn!(
                    target: TARGET,
                    %owner,
                    %target,
                    %qtype,
                    reason = %rule,
                    "the lookup of an ANAME target broke a rule of the zone of its owner"
                );
                true
            }
            Self::Panicked => false,
        }
    }
}

/// Look up A and AAAA of every target of `aname`, the owner `key`, one after another, and join the
/// answers into one set. Each lookup holds the chain it read to the two rules of an ANAME of the
/// zone of `key` ([`DnsService::flatten_lookup_of`]), so a chain that broke one fails the lookup and
/// the set keeps its last good value.
///
/// In turn rather than at once, so the lookups of one owner never take more than one place of the
/// background budget. Owners run beside one another, so a slow owner holds up no other one. A
/// lookup that finds no place ends the turn of its owner at once, rather than stay in flight where
/// an owner with a local target, which needs no place, could run.
///
/// A lookup reads the records of the chain from the target alone: the addresses at its end, and
/// the lifetime of the chain and of the denial at its end. Each answer runs out at the time it
/// arrived plus that lifetime, and the ANAME records run out at the read plus theirs. The set is
/// fresh until the first of these. An answer other than NOERROR fails the lookup: a target that
/// does not exist, or one that failed to resolve.
async fn flatten(service: &DnsService, key: &OwnerKey, aname: &AnameOwner) -> Outcome {
    let mut four = Vec::new();
    let mut six = Vec::new();
    let mut least = aname.ttl();
    let mut runs_out: Option<Instant> = None;
    // The chain of each lookup, which the hand-over of a revision judges again.
    let mut chains = Vec::new();
    for target in aname.targets() {
        for qtype in [RecordType::A, RecordType::AAAA] {
            let looked = match service.flatten_lookup_of(key.zone(), target, qtype).await {
                Ok(looked) => looked,
                Err(rule) => {
                    return Outcome::Failed(Failure::Forbidden {
                        target: target.clone(),
                        qtype,
                        rule,
                    });
                }
            };
            let (answers, authorities) = match looked {
                Lookup::Skipped => return Outcome::Skipped,
                Lookup::Answered { rcode, .. } if rcode != Rcode::NOERROR => {
                    return Outcome::Failed(Failure::Answered {
                        target: target.clone(),
                        qtype,
                        rcode,
                    });
                }
                Lookup::Answered {
                    answers,
                    authorities,
                    ..
                } => (answers, authorities),
            };
            let arrived = Instant::now();
            // The records of the chain from the target, and no other record of the answer section:
            // an upstream can carry what nobody asked for. So a record of another name cannot hide
            // the denial at the end of the chain.
            let names = chain(target, &answers);
            chains.push((qtype, names.clone()));
            let on_chain: Vec<Record<'static>> = answers
                .into_iter()
                .filter(|record| on_chain(&names, record))
                .collect();
            let end = names.last().unwrap_or(target);
            for record in on_chain.iter().filter(|record| record.name == *end) {
                match record.rdata {
                    RData::A(address) if qtype == RecordType::A => four.push(address),
                    RData::Aaaa(address) if qtype == RecordType::AAAA => six.push(address),
                    _ => {}
                }
            }
            let lifetime = lifetime_of(&on_chain, &authorities, qtype);
            least = least.min(lifetime);
            let ends = arrived + span_of(lifetime);
            runs_out = Some(runs_out.map_or(ends, |earlier| earlier.min(ends)));
        }
    }
    let read_at = Instant::now();
    let own = read_at + span_of(aname.ttl());
    let expires = runs_out.map_or(own, |ends| ends.min(own));
    Outcome::Read {
        set: FlatSet::read_until(four, six, read_at, expires, least).with_chains(chains),
        read_at,
    }
}

/// A lifetime as a span of time.
fn span_of(lifetime: Ttl) -> Duration {
    Duration::from_secs(u64::from(lifetime.seconds()))
}

/// The wait after a lookup that read a set with `left` before it expires: nine tenths of it, one
/// second at least and one hour at most. A set of lifetime zero gets the next lookup a second
/// later.
fn wait_after_read(left: Duration) -> Duration {
    (left.saturating_mul(9) / 10).clamp(SHORTEST_READ_WAIT, LONGEST_READ_WAIT)
}

/// The wait after the `failures`-th failed lookup in a row: 30 seconds, doubling, five minutes
/// at most.
fn wait_after_failure(failures: u32) -> Duration {
    let doublings = failures.saturating_sub(1).min(4);
    (FIRST_FAILURE_WAIT * 2u32.pow(doublings)).min(LONGEST_FAILURE_WAIT)
}

/// The wait after the `skips`-th skipped lookup in a row: one second, doubling, 30 seconds at
/// most.
fn wait_after_skip(skips: u32) -> Duration {
    let doublings = skips.saturating_sub(1).min(5);
    (FIRST_SKIP_WAIT * 2u32.pow(doublings)).min(LONGEST_SKIP_WAIT)
}

#[cfg(any(test, feature = "test-support"))]
pub mod testing {
    use super::*;

    /// Somewhere to keep what was logged, so the test can read it.
    #[derive(Clone, Default)]
    pub struct Kept(Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for Kept {
        fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .extend_from_slice(buffer);
            Ok(buffer.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Kept {
        type Writer = Self;

        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    impl Kept {
        /// What was logged so far.
        pub fn text(&self) -> String {
            String::from_utf8_lossy(
                &self
                    .0
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone(),
            )
            .into_owned()
        }

        /// A subscriber that writes here, from `level` up, with no colors.
        ///
        /// It keeps a second dispatcher alive for the whole test binary first. With one dispatcher
        /// registered, `tracing` reads the interest of a callsite that it meets for the first time
        /// from the default of the thread that meets it. A test on another thread, with no
        /// subscriber, can meet a callsite of the task first, while this test runs: the callsite
        /// then reads as never wanted, and this test logs nothing. With two dispatchers, the
        /// interest comes from every dispatcher alive, this one included. Found as a test that
        /// logged nothing in about one full run in twelve.
        pub fn subscriber(&self, level: tracing::Level) -> impl tracing::Subscriber + use<> {
            static SECOND: std::sync::LazyLock<tracing::Dispatch> =
                std::sync::LazyLock::new(|| {
                    tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default())
                });
            std::sync::LazyLock::force(&SECOND);
            tracing_subscriber::fmt()
                .with_writer(self.clone())
                .with_ansi(false)
                .with_max_level(level)
                .finish()
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
