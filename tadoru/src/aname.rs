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
pub(crate) fn watch(
    service: DnsService,
    live: Arc<config::Live>,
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
    revision: Option<u64>,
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
    revision: u64,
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
            .is_some_and(|before| revision != before.saturating_add(1));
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
        (revision, fence): (u64, Fence),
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

#[cfg(test)]
pub(crate) mod testing {
    use super::*;

    /// Somewhere to keep what was logged, so the test can read it.
    #[derive(Clone, Default)]
    pub(crate) struct Kept(Arc<std::sync::Mutex<Vec<u8>>>);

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
        pub(crate) fn text(&self) -> String {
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
        pub(crate) fn subscriber(&self, level: tracing::Level) -> impl tracing::Subscriber + use<> {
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
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

    use dns_proto::{Class, Message, Opcode, Question};
    use pipeline::{QueryContext, Relays, Response, Settings, Transport};

    use super::testing::Kept;
    use super::*;

    /// The zones of `example.test`, with `lines` after its SOA and NS. The SOA denies for `minimum`
    /// seconds.
    fn zones_of(lines: &str, minimum: u32) -> Arc<zone::Zones> {
        let text = format!(
            "$TTL 300\n@ IN SOA ns.example.test. admin.example.test. \
             ( 1 3600 600 604800 {minimum} )\n\
             @ IN NS ns.example.test.\nns IN A 192.0.2.53\n{lines}"
        );
        let one = zone::Zone::read(
            zone::ZoneId::new("example-test").unwrap(),
            Name::from_text("example.test").unwrap(),
            &text,
        )
        .expect("a zone this test wrote");
        Arc::new(zone::Zones::new(vec![one], zone::Served::Upstream).expect("one zone"))
    }

    /// A service that answers the zone of [`zones_of`].
    fn serving(lines: &str, minimum: u32) -> DnsService {
        DnsService::new().with_zones(zones_of(lines, minimum))
    }

    /// Put the zone of `lines` in force under `revision`, with the same map of sets.
    fn revise(service: &DnsService, revision: u64, lines: &str, minimum: u32) {
        service.reload(
            revision,
            Settings {
                zones: zones_of(lines, minimum),
                ..service.settings()
            },
        );
    }

    /// One turn of the task, in line: follow the owners, then look up each one and settle it.
    async fn turn(service: &DnsService, task: &mut Task) {
        task.follow(service, Instant::now());
        let revision = task.revision.unwrap();
        let keys: Vec<OwnerKey> = task.owners.keys().cloned().collect();
        for key in keys {
            let aname = task.owners[&key].aname.clone();
            let outcome = flatten(service, &key, &aname).await;
            task.finish(
                service,
                &Started {
                    key,
                    revision,
                    fence: service.flattened().fence(),
                },
                outcome,
                Instant::now(),
            );
        }
    }

    /// A lookup that never ends, as one that waits for an upstream, for the owner `key`.
    fn pending(task: &mut Task, key: OwnerKey) {
        let revision = task.revision.unwrap();
        let handle = task.running.spawn(std::future::pending::<Outcome>());
        task.lookups.insert(
            handle.id(),
            (
                Started {
                    key,
                    revision,
                    fence: Fence::default(),
                },
                handle,
            ),
        );
    }

    /// Wait up to ten seconds for the set of `owner` to hold `address` alone, and return it.
    async fn read_by(service: &DnsService, owner: OwnerKey, address: Ipv4Addr) -> Arc<FlatSet> {
        let until = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(set) = service.flattened().get(&owner)
                && set.a() == [address]
            {
                return set;
            }
            assert!(Instant::now() < until, "the set never read {address}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Whether `ttl`, read now, is what a lifetime of `seconds` leaves that started at `before` or
    /// later: never more than `seconds`, and less only by the whole seconds that passed since.
    fn counts_down(ttl: u32, seconds: u32, before: Instant) -> bool {
        let passed = u32::try_from(before.elapsed().as_secs()).unwrap_or(u32::MAX);
        ttl <= seconds && ttl.saturating_add(passed).saturating_add(1) >= seconds
    }

    fn key(owner: &str) -> OwnerKey {
        OwnerKey::new(
            zone::ZoneId::new("example-test").unwrap(),
            Name::from_text(owner).unwrap(),
        )
    }

    /// A query to `service` from a client on the loopback, as a transport sends it.
    async fn ask(service: &DnsService, name: &str, qtype: RecordType) -> Message<'static> {
        let question = Question {
            name: Name::from_text(name).unwrap(),
            qtype,
            qclass: Class::IN,
        };
        let mut query = Message::query(7, Opcode::QUERY, question);
        query.flags = query.flags.with_recursion_desired(true);
        let mut bytes = Vec::new();
        query.write(&mut bytes).unwrap();
        let context = QueryContext {
            client: pipeline::PeerAddress::new(SocketAddr::from((Ipv4Addr::LOCALHOST, 5353)))
                .expect("not mapped"),
            arrived_on: SocketAddr::from((Ipv4Addr::LOCALHOST, 53)),
            transport: Transport::Udp,
            max_udp_payload: 1232,
            received_at: std::time::Instant::now(),
            client_address: None,
            relays: Relays::Ip {
                proxy_header: false,
                http: None,
            },
            gate: None,
        };
        let mut out = Vec::new();
        assert_eq!(
            service.handle(&bytes, context, &mut out).await,
            Response::Answered
        );
        Message::parse(&out).unwrap().into_owned()
    }

    /// The lifetime a client gets is the smallest of the ANAME records, of the alias on the way to
    /// the target, of the address, and of the denial of the family the target does not hold. The
    /// owner answers the address of its target, owned by the owner, from the first turn on.
    #[tokio::test]
    async fn an_owner_answers_its_target_with_the_smallest_lifetime() {
        let service = serving(
            "@ 600 IN ANAME www.example.test.\nwww 60 IN CNAME host\nhost IN A 192.0.2.10\n",
            30,
        );
        let mut task = Task::default();
        let first = ask(&service, "example.test", RecordType::A).await;
        assert_eq!(
            first.rcode(),
            Rcode::SERVFAIL,
            "no set before the first turn"
        );

        let before = Instant::now();
        turn(&service, &mut task).await;
        let answer = ask(&service, "example.test", RecordType::A).await;
        assert_eq!(answer.rcode(), Rcode::NOERROR);
        assert_eq!(answer.answers.len(), 1);
        assert_eq!(answer.answers[0].name.to_string(), "example.test.");
        assert_eq!(
            answer.answers[0].rdata,
            RData::A(Ipv4Addr::new(192, 0, 2, 10))
        );
        // The AAAA denial of `host` holds for 30 seconds, under the alias of 60 and the rest. The
        // set keeps the moment that denial runs out, and a query rounds the time left down.
        let ttl = answer.answers[0].ttl.seconds();
        assert!(counts_down(ttl, 30, before), "{ttl}");
        let set = service.flattened().get(&key("example.test")).unwrap();
        assert!(set.expires() >= before + Duration::from_secs(30));

        let denied = ask(&service, "example.test", RecordType::AAAA).await;
        assert_eq!(denied.rcode(), Rcode::NOERROR);
        assert!(denied.answers.is_empty());
        // Nine tenths of the time left at the read.
        let owner = &task.owners[&key("example.test")];
        assert!(owner.due >= before + Duration::from_secs(27));
        assert!(owner.due <= Instant::now() + Duration::from_secs(27));
    }

    /// The ANAME records decide the lifetime where theirs is the smallest.
    #[tokio::test]
    async fn the_aname_records_can_decide_the_lifetime() {
        let service = serving(
            "@ 10 IN ANAME host.example.test.\nhost IN A 192.0.2.10\nhost IN AAAA 2001:db8::10\n",
            300,
        );
        let mut task = Task::default();
        let before = Instant::now();
        turn(&service, &mut task).await;
        let answer = ask(&service, "example.test", RecordType::A).await;
        let ttl = answer.answers[0].ttl.seconds();
        assert!(counts_down(ttl, 10, before), "{ttl}");
    }

    /// Two targets make one set, each address once, with the smallest lifetime of the two.
    #[tokio::test]
    async fn two_targets_make_one_set() {
        let service = serving(
            "@ IN ANAME a.example.test.\n@ IN ANAME b.example.test.\n\
             a 100 IN A 192.0.2.1\na 100 IN A 192.0.2.2\nb 50 IN A 192.0.2.2\n\
             a 100 IN AAAA 2001:db8::1\nb 50 IN AAAA 2001:db8::1\n",
            3_600,
        );
        let mut task = Task::default();
        let before = Instant::now();
        turn(&service, &mut task).await;
        let set = service.flattened().get(&key("example.test")).unwrap();
        assert_eq!(
            set.a(),
            [Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 2)]
        );
        assert_eq!(set.aaaa(), ["2001:db8::1".parse::<Ipv6Addr>().unwrap()]);
        let ttl = set.ttl_at(Instant::now()).unwrap().seconds();
        assert!(counts_down(ttl, 50, before), "{ttl}");
    }

    /// A target that does not exist fails the lookup, and the owner has no set.
    #[tokio::test]
    async fn a_target_that_does_not_exist_fails_the_lookup() {
        let service = serving("@ IN ANAME none.example.test.\n", 30);
        let mut task = Task::default();
        turn(&service, &mut task).await;
        assert_eq!(task.owners[&key("example.test")].failures, 1);
        assert_eq!(service.flattened().get(&key("example.test")), None);
    }

    /// A failed lookup marks the set in the map failed, so it answers as stale past its lifetime.
    /// A set past its stale limit stays as it is, and answers nothing. A slot with no set, as one
    /// that a revision made anew, stays empty.
    #[tokio::test]
    async fn a_failed_lookup_marks_the_set_in_the_map() {
        let service = serving("@ IN ANAME host.example.test.\nhost IN A 192.0.2.10\n", 30);
        let mut task = Task::default();
        turn(&service, &mut task).await;
        let key = key("example.test");
        let owner = task.owners.get_mut(&key).unwrap();
        let failed_at = Instant::now();
        owner.settle(
            &service,
            &key,
            (service.revision(), service.flattened().fence()),
            Outcome::Failed(Failure::Panicked),
            failed_at,
        );
        assert_eq!(owner.failures, 1);
        assert!(owner.due >= failed_at + Duration::from_secs(30));
        let set = service.flattened().get(&key).unwrap();
        assert!(set.failed());
        assert_eq!(set.ttl_at(set.expires()), Ttl::new(30));

        let old = FlatSet::read(
            Vec::new(),
            Vec::new(),
            Instant::now(),
            Ttl::new(60).unwrap(),
        );
        assert!(
            service
                .flattened()
                .insert(&key, service.revision(), old.clone())
        );
        owner.settle(
            &service,
            &key,
            (service.revision(), service.flattened().fence()),
            Outcome::Failed(Failure::Panicked),
            old.stale_until(),
        );
        assert_eq!(service.flattened().get(&key).as_deref(), Some(&old));
        assert_eq!(old.ttl_at(old.stale_until()), None);

        service.flattened().remove(&key);
        service.flattened().add(key.clone());
        owner.settle(
            &service,
            &key,
            (service.revision(), service.flattened().fence()),
            Outcome::Failed(Failure::Panicked),
            Instant::now(),
        );
        assert_eq!(service.flattened().get(&key), None);
    }

    /// A set that `Flattened` refused, because a reload handed over another revision while the
    /// lookup ran, sets no timer: the next lookup is due at once.
    #[test]
    fn a_refused_set_makes_the_next_lookup_due_at_once() {
        let service = serving("@ IN ANAME host.example.test.\nhost IN A 192.0.2.10\n", 30);
        let key = key("example.test");
        service.flattened().add(key.clone());
        let now = Instant::now();
        let mut owner = Owner::new(service.aname_owners().1[0].1.clone(), now);
        let read = || Outcome::Read {
            set: FlatSet::read(Vec::new(), Vec::new(), now, Ttl::new(300).unwrap()),
            read_at: now,
        };
        owner.settle(
            &service,
            &key,
            (service.revision() + 1, service.flattened().fence()),
            read(),
            now,
        );
        assert_eq!(owner.due, now);
        assert_eq!(service.flattened().get(&key), None);
        owner.settle(
            &service,
            &key,
            (service.revision(), service.flattened().fence()),
            read(),
            now,
        );
        assert_eq!(owner.due, now + Duration::from_secs(270));
    }

    /// A skipped lookup waits a second, then two, and so on, and a lookup that read a set starts
    /// the count again.
    #[test]
    fn a_skipped_lookup_waits_longer_each_time() {
        let service = serving("@ IN ANAME host.example.test.\nhost IN A 192.0.2.10\n", 30);
        let key = key("example.test");
        service.flattened().add(key.clone());
        let now = Instant::now();
        let mut owner = Owner::new(service.aname_owners().1[0].1.clone(), now);
        owner.settle(
            &service,
            &key,
            (service.revision(), service.flattened().fence()),
            Outcome::Skipped,
            now,
        );
        assert_eq!(owner.due, now + Duration::from_secs(1));
        owner.settle(
            &service,
            &key,
            (service.revision(), service.flattened().fence()),
            Outcome::Skipped,
            now,
        );
        assert_eq!(owner.due, now + Duration::from_secs(2));
        assert_eq!(owner.failures, 0, "a skip is no failure");
        let read = Outcome::Read {
            set: FlatSet::read(Vec::new(), Vec::new(), now, Ttl::new(30).unwrap()),
            read_at: now,
        };
        owner.settle(
            &service,
            &key,
            (service.revision(), service.flattened().fence()),
            read,
            now,
        );
        owner.settle(
            &service,
            &key,
            (service.revision(), service.flattened().fence()),
            Outcome::Skipped,
            now,
        );
        assert_eq!(owner.due, now + Duration::from_secs(1));
    }

    /// A zone of `id` at `apex` with `lines` after its SOA and NS, and its own `query_from` where
    /// `list` names one.
    fn listed(id: &str, apex: &str, lines: &str, list: Option<&[&str]>) -> zone::Zone {
        let text = format!(
            "$TTL 300\n@ IN SOA ns.{apex}. admin.{apex}. ( 1 3600 600 604800 30 )\n\
             @ IN NS ns.{apex}.\nns IN A 192.0.2.53\n{lines}"
        );
        let ranges = list.map(|list| {
            list.iter()
                .map(|text| dns_proto::IpNet::parse(text).unwrap())
                .collect()
        });
        zone::Zone::read(
            zone::ZoneId::new(id).unwrap(),
            Name::from_text(apex).unwrap(),
            &text,
        )
        .expect("a zone this test wrote")
        .with_overrides(zone::Overrides::new(None, None, ranges))
    }

    /// A set that a lookup read across a publish of zones is not stored, and its owner is due again
    /// at once: the publish added a cut that sends the chain of the set to a `[[forward]]`, which
    /// the owner's zone may not read, and it judged no set of that lookup, because none was stored
    /// yet. A set read after the publish is judged as any. Review found such a set stored.
    #[tokio::test]
    async fn a_set_read_across_a_publish_of_zones_is_not_stored() {
        let zones = |cut: bool| {
            let lines = match cut {
                false => "@ IN ANAME host.example.test.\nhost IN A 192.0.2.10\n",
                true => {
                    "@ IN ANAME host.example.test.\nhost IN NS ns.host.example.test.\n\
                         ns.host IN A 192.0.2.11\n"
                }
            };
            // Every address may ask the zone, which the default allow_recursion does not cover, so
            // the rule of the forward refuses its chain once the cut comes. The default of
            // query_from is that list now, so the zone writes its own.
            let zone = listed(
                "example-test",
                "example.test",
                lines,
                Some(&["0.0.0.0/0", "::/0"]),
            );
            Arc::new(zone::Zones::new(vec![zone], zone::Served::Upstream).unwrap())
        };
        let service = DnsService::new();
        service.reload(
            1,
            Settings {
                zones: zones(false),
                recursion: tadoru_core::Recursion::default(),
                forwards: tadoru_core::Forwards::of(vec![tadoru_core::Forward::new(
                    Name::from_text("host.example.test").unwrap(),
                    tadoru_core::Forwarder::Plain(SocketAddr::from((Ipv4Addr::LOCALHOST, 9))),
                    Vec::new(),
                    tadoru_core::Dnssec::Insecure { note: None },
                    false,
                )]),
                ..service.settings()
            },
        );
        let key = key("example.test");
        service.flattened().add(key.clone());
        let aname = zones(false)
            .iter()
            .find(|zone| zone.id().as_str() == "example-test")
            .unwrap()
            .anames()[0]
            .clone();
        let mut owner = Owner::new(aname.clone(), Instant::now());
        // The lookup starts, reads, and a publish comes before its set is written.
        let started = service.flattened().fence();
        let outcome = flatten(&service, &key, &aname).await;
        assert!(matches!(outcome, Outcome::Read { .. }), "{outcome:?}");
        service.reload_zones(zones(true), None);
        let now = Instant::now();
        owner.settle(&service, &key, (service.revision(), started), outcome, now);
        assert_eq!(
            service.flattened().get(&key),
            None,
            "a set across the publish"
        );
        assert_eq!(owner.due, now);
        // A lookup under the new zones is refused by the rule of the forward.
        let started = service.flattened().fence();
        let outcome = flatten(&service, &key, &aname).await;
        assert!(
            matches!(outcome, Outcome::Failed(Failure::Forbidden { .. })),
            "{outcome:?}"
        );
        owner.settle(&service, &key, (service.revision(), started), outcome, now);
        assert_eq!(service.flattened().get(&key), None);
    }

    /// A lookup that a rule of the owner's zone refuses drops the set, so the owner answers Not
    /// Ready, SERVFAIL, at once, rather than its last addresses for up to a day:
    /// a refusal is no passing failure. A failure of another kind keeps the set, marked failed.
    #[tokio::test]
    async fn a_lookup_that_a_rule_refuses_drops_the_set() {
        let open = listed(
            "example-test",
            "example.test",
            "@ IN ANAME nas.home.test.\n",
            None,
        );
        let narrow = listed(
            "home-test",
            "home.test",
            "nas IN A 192.168.1.10\n",
            Some(&["192.168.1.0/24"]),
        );
        let aname = open.anames()[0].clone();
        let zones = zone::Zones::new(vec![open, narrow], zone::Served::Upstream).unwrap();
        let service = DnsService::new().with_zones(Arc::new(zones));
        let key = key("example.test");
        service.flattened().add(key.clone());
        let last = || {
            let now = Instant::now();
            FlatSet::new(
                vec![Ipv4Addr::new(192, 0, 2, 1)],
                Vec::new(),
                now + Duration::from_secs(300),
                now + Duration::from_secs(86_400),
            )
        };
        let mut owner = Owner::new(aname.clone(), Instant::now());

        // Another failure keeps the set.
        assert!(service.flattened().insert(&key, service.revision(), last()));
        let fence = service.flattened().fence();
        owner.settle(
            &service,
            &key,
            (service.revision(), fence),
            Outcome::Failed(Failure::Panicked),
            Instant::now(),
        );
        assert!(service.flattened().get(&key).is_some(), "a passing failure");

        // A refusal by a rule drops it.
        assert!(service.flattened().insert(&key, service.revision(), last()));
        let fence = service.flattened().fence();
        let outcome = flatten(&service, &key, &aname).await;
        assert!(
            matches!(outcome, Outcome::Failed(Failure::Forbidden { .. })),
            "{outcome:?}"
        );
        owner.settle(
            &service,
            &key,
            (service.revision(), fence),
            outcome,
            Instant::now(),
        );
        assert_eq!(service.flattened().get(&key), None);
        // The query of this test sends no OPT record, so the code 14 that an owner with no set
        // gives does not show here; the answer is the SERVFAIL of Not Ready.
        let message = ask(&service, "example.test", RecordType::A).await;
        assert_eq!(message.rcode(), Rcode::SERVFAIL);
        assert!(message.answers.is_empty());
    }

    /// A lookup of the task holds the chain it read to the rules of the zone of its owner. A target
    /// in a zone narrower than the owner's fails the lookup, so the set keeps its last good value,
    /// and the warning names the rule. The same target for an owner of that zone reads a set.
    #[tokio::test]
    async fn a_target_in_a_narrower_zone_fails_the_lookup() {
        let zone = |id: &str, apex: &str, lines: &str, list: Option<&[&str]>| {
            let text = format!(
                "$TTL 300\n@ IN SOA ns.{apex}. admin.{apex}. ( 1 3600 600 604800 30 )\n\
                 @ IN NS ns.{apex}.\nns IN A 192.0.2.53\n{lines}"
            );
            let ranges = list.map(|list| {
                list.iter()
                    .map(|text| dns_proto::IpNet::parse(text).unwrap())
                    .collect()
            });
            zone::Zone::read(
                zone::ZoneId::new(id).unwrap(),
                Name::from_text(apex).unwrap(),
                &text,
            )
            .expect("a zone this test wrote")
            .with_overrides(zone::Overrides::new(None, None, ranges))
        };
        let open = zone(
            "example-test",
            "example.test",
            "@ IN ANAME nas.home.test.\n",
            None,
        );
        let narrow = zone(
            "home-test",
            "home.test",
            "@ IN ANAME nas.home.test.\nnas IN A 192.168.1.10\n",
            Some(&["192.168.1.0/24"]),
        );
        let wide = open.anames()[0].clone();
        let inside = narrow.anames()[0].clone();
        let zones = zone::Zones::new(vec![open, narrow], zone::Served::Upstream).unwrap();
        let service = DnsService::new().with_zones(Arc::new(zones));
        let outcome = flatten(&service, &key("example.test"), &wide).await;
        let Outcome::Failed(failure) = outcome else {
            panic!("{outcome:?}");
        };
        assert!(matches!(failure, Failure::Forbidden { .. }), "{failure:?}");
        // The warning of the streak names the rule and the zone, so an operator reads why a lookup
        // that a client of this server can make fails here.
        let kept = Kept::default();
        let subscriber = kept.subscriber(tracing::Level::INFO);
        let owner = Name::from_text("example.test").unwrap();
        assert!(tracing::subscriber::with_default(subscriber, || failure.warn(&owner)));
        let text = kept.text();
        assert!(
            text.contains("broke a rule")
                && text.contains("nas.home.test. is in zone home-test, whose query_from does not cover that of zone example-test"),
            "{text}"
        );
        let home = OwnerKey::new(
            zone::ZoneId::new("home-test").unwrap(),
            Name::from_text("home.test").unwrap(),
        );
        let outcome = flatten(&service, &home, &inside).await;
        let Outcome::Read { set, .. } = outcome else {
            panic!("{outcome:?}");
        };
        // The set holds the chain of each lookup, which the hand-over judges again.
        let nas = vec![Name::from_text("nas.home.test").unwrap()];
        assert_eq!(
            set.chains(),
            [(RecordType::A, nas.clone()), (RecordType::AAAA, nas)]
        );
    }

    /// A revision ends every running lookup, and their owners are due again at once. A lookup of
    /// the older revision that ends anyway writes nothing.
    #[tokio::test]
    async fn a_revision_ends_every_running_lookup() {
        let lines = "@ IN ANAME host.example.test.\nwww IN ANAME host.example.test.\n\
                     host IN A 192.0.2.10\n";
        let service = serving(lines, 30);
        let mut task = Task::default();
        task.follow(&service, Instant::now());
        let first = task.revision.unwrap();
        for owner in ["example.test", "www.example.test"] {
            pending(&mut task, key(owner));
            task.owners.get_mut(&key(owner)).unwrap().due =
                Instant::now() + Duration::from_secs(60);
        }

        revise(&service, first + 1, lines, 30);
        let now = Instant::now();
        task.follow(&service, now);
        assert_eq!(task.in_flight(), 0);
        assert!(!task.runs(&key("example.test")));
        // An ended lookup keeps its owner until it is joined, so a panic can still name it, and
        // the join of the loop forgets it.
        assert_eq!(task.lookups.len(), 2);
        for _ in 0..2 {
            let joined = task.running.join_next_with_id().await.unwrap();
            let ended = joined.as_ref().unwrap_err();
            assert!(ended.is_cancelled());
            assert!(task.lookups.contains_key(&ended.id()));
            task.joined(&service, joined);
        }
        assert!(task.lookups.is_empty());
        assert_eq!(task.owners[&key("example.test")].due, now);
        assert_eq!(task.owners[&key("www.example.test")].due, now);

        let aname = task.owners[&key("example.test")].aname.clone();
        let outcome = flatten(&service, &key("example.test"), &aname).await;
        let started = Started {
            key: key("example.test"),
            revision: first,
            fence: service.flattened().fence(),
        };
        task.finish(&service, &started, outcome, Instant::now());
        assert_eq!(service.flattened().get(&key("example.test")), None);
    }

    /// The report for the API names each owner of the revision that the task follows, with the
    /// state of its set as the gauge counts it and the time of its last success. A revision is
    /// published as the task follows it, so a new owner reads missing at once. The time stays
    /// across a revision that keeps the owner, and goes with a change of its ANAME records.
    #[tokio::test]
    async fn the_report_gives_each_owner_its_state_and_its_last_success() {
        let lines = "@ IN ANAME host.example.test.\na IN ANAME host.example.test.\n\
                     host IN A 192.0.2.10\nother IN A 192.0.2.20\n";
        let service = serving(lines, 30);
        let mut task = Task::default();
        let report = Arc::clone(&task.published);
        let owner = |name: &str| {
            let key = (String::from("example-test"), Name::from_text(name).unwrap());
            report.load().owners.get(&key).copied()
        };
        task.follow(&service, Instant::now());
        assert_eq!(report.load().owners.len(), 2);
        assert_eq!(
            owner("example.test"),
            Some(tadoru_core::AnameOwnerReport {
                state: tadoru_core::AnameSetState::Missing,
                succeeded: None,
            })
        );

        let before = SystemTime::now();
        turn(&service, &mut task).await;
        task.report(&service, Instant::now());
        let apex = owner("example.test").unwrap();
        assert_eq!(apex.state, tadoru_core::AnameSetState::Fresh);
        let succeeded = apex.succeeded.expect("a lookup wrote the set");
        assert!(succeeded >= before && succeeded <= SystemTime::now());
        assert!(report.load().sampled.is_some_and(|at| at >= succeeded));
        let flattened = service.flattened();
        assert!(flattened.fail(&key("a.example.test"), service.revision(), Instant::now()));
        task.report(&service, Instant::now() + Duration::from_secs(61));
        assert_eq!(
            owner("a.example.test").unwrap().state,
            tadoru_core::AnameSetState::Stale
        );

        revise(
            &service,
            1,
            "@ IN ANAME host.example.test.\na IN ANAME other.example.test.\n\
             host IN A 192.0.2.10\nother IN A 192.0.2.20\nb IN ANAME host.example.test.\n",
            30,
        );
        task.follow(&service, Instant::now());
        assert_eq!(owner("example.test").unwrap().succeeded, Some(succeeded));
        assert_eq!(owner("a.example.test").unwrap().succeeded, None);
        assert_eq!(
            owner("b.example.test").unwrap().state,
            tadoru_core::AnameSetState::Missing
        );
    }

    /// Revisions that the task did not follow one by one can change the targets of an owner and
    /// change them back, so an owner that looks kept starts again with no success. The report
    /// carries the revision that the task follows. Review found the time of the success kept across
    /// such a change.
    #[tokio::test]
    async fn revisions_that_the_task_skipped_clear_the_success() {
        let lines = "@ IN ANAME host.example.test.\nhost IN A 192.0.2.10\nother IN A 192.0.2.20\n";
        let service = serving(lines, 30);
        let mut task = Task::default();
        let report = Arc::clone(&task.published);
        let apex = || {
            let key = (
                String::from("example-test"),
                Name::from_text("example.test").unwrap(),
            );
            report.load().owners.get(&key).copied().unwrap()
        };
        turn(&service, &mut task).await;
        task.report(&service, Instant::now());
        assert!(apex().succeeded.is_some());
        revise(
            &service,
            1,
            "@ IN ANAME other.example.test.\nhost IN A 192.0.2.10\nother IN A 192.0.2.20\n",
            30,
        );
        revise(&service, 2, lines, 30);
        task.follow(&service, Instant::now());
        assert_eq!(report.load().revision, 2);
        assert_eq!(
            apex().succeeded,
            None,
            "a change and its undo that the task skipped"
        );
    }

    /// The wall time of the test, in seconds since 1970.
    static STEPPED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    /// The clock of [`STEPPED`].
    fn stepped() -> SystemTime {
        SystemTime::UNIX_EPOCH
            + Duration::from_secs(STEPPED.load(std::sync::atomic::Ordering::SeqCst))
    }

    /// A success after a reset of the time of the success and a clock that stepped back still
    /// publishes no earlier time than the task published before, because the floor is kept apart
    /// from the success.
    #[tokio::test]
    async fn a_success_after_a_reset_and_a_step_back_moves_no_time_back() {
        let lines = "@ IN ANAME host.example.test.\nhost IN A 192.0.2.10\nother IN A 192.0.2.20\n";
        let service = serving(lines, 30);
        let mut task = Task {
            clock: WallClock(stepped),
            ..Task::default()
        };
        let report = Arc::clone(&task.published);
        let apex = || {
            let key = (
                String::from("example-test"),
                Name::from_text("example.test").unwrap(),
            );
            report.load().owners.get(&key).copied().unwrap()
        };
        let first = SystemTime::UNIX_EPOCH + Duration::from_secs(2_000_000_000);
        STEPPED.store(2_000_000_000, std::sync::atomic::Ordering::SeqCst);
        turn(&service, &mut task).await;
        task.report(&service, Instant::now());
        assert_eq!(apex().succeeded, Some(first));
        // The clock steps back a day, and two revisions that the task skips clear the success.
        STEPPED.store(2_000_000_000 - 86_400, std::sync::atomic::Ordering::SeqCst);
        revise(
            &service,
            1,
            "@ IN ANAME other.example.test.\nhost IN A 192.0.2.10\nother IN A 192.0.2.20\n",
            30,
        );
        revise(&service, 2, lines, 30);
        task.follow(&service, Instant::now());
        assert_eq!(apex().succeeded, None);
        turn(&service, &mut task).await;
        task.report(&service, Instant::now());
        assert_eq!(
            apex().succeeded,
            Some(first),
            "a success after the step back"
        );
        assert_eq!(report.load().sampled, Some(first));
    }

    /// The times of the report never move back where the clock steps back: the time of the sample
    /// stays at the latest one published, and no success is later than its sample.
    #[test]
    fn the_times_of_the_report_never_move_back() {
        let now = SystemTime::now();
        let later = now + Duration::from_secs(3_600);
        assert_eq!(not_before(Some(later), now), later);
        assert_eq!(not_before(Some(now), later), later);
        assert_eq!(not_before(None, now), now);
        let service = serving("@ IN ANAME host.example.test.\nhost IN A 192.0.2.10\n", 30);
        let mut task = Task::default();
        task.follow(&service, Instant::now());
        let key = key("example.test");
        task.owners.get_mut(&key).unwrap().succeeded = Some(later + Duration::from_secs(60));
        task.wall = Some(later);
        task.report(&service, Instant::now());
        let report = task.published.load();
        assert_eq!(
            report.sampled,
            Some(later),
            "the clock is an hour behind the last sample"
        );
        let owner = (
            String::from("example-test"),
            Name::from_text("example.test").unwrap(),
        );
        assert_eq!(report.owners[&owner].succeeded, Some(later));
    }

    /// A revision that the task follows sets `dns_aname_sets` and the report from one sample, so
    /// the gauge names a new owner as the report does.
    #[test]
    fn a_revision_sets_the_gauge_and_the_report_together() {
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        let service = serving(
            "@ IN ANAME host.example.test.\na IN ANAME host.example.test.\nhost IN A 192.0.2.10\n",
            30,
        );
        let mut task = Task::default();
        metrics::with_local_recorder(&recorder, || task.follow(&service, Instant::now()));
        let text = handle.render();
        assert!(
            text.contains(r#"dns_aname_sets{state="missing"} 2"#),
            "{text}"
        );
        assert_eq!(task.published.load().owners.len(), 2);
    }

    /// A new revision makes every owner due at once, rather than at the time its last set gave. A
    /// reload that keeps the sets keeps them until the lookup ends, and one where a rebinding
    /// setting changed drops them.
    #[tokio::test]
    async fn a_new_revision_looks_every_owner_up_at_once() {
        let service = serving(
            "@ IN ANAME host.example.test.\nhost IN A 192.0.2.10\nhost IN AAAA ::1\n",
            300,
        );
        let check = |on: bool| tadoru_core::Rebinding::new(on, Vec::new(), Vec::new(), Vec::new());
        let mut task = Task::default();
        turn(&service, &mut task).await;
        let owner = key("example.test");
        let due = task.owners[&owner].due;
        assert!(due > Instant::now() + Duration::from_secs(60));

        let settings = Settings {
            rebinding: check(false),
            ..service.settings()
        };
        service.reload(1, settings);
        let now = Instant::now();
        task.follow(&service, now);
        assert_eq!(task.owners[&owner].due, now);
        assert!(
            service.flattened().get(&owner).is_some(),
            "the check off keeps the set"
        );
        turn(&service, &mut task).await;
        assert!(task.owners[&owner].due > Instant::now() + Duration::from_secs(60));

        let settings = Settings {
            rebinding: check(true),
            ..service.settings()
        };
        service.reload(2, settings);
        assert_eq!(service.flattened().get(&owner), None);
        let now = Instant::now();
        task.follow(&service, now);
        assert_eq!(task.owners[&owner].due, now);
        turn(&service, &mut task).await;
        assert!(service.flattened().get(&owner).is_some());
    }

    /// A revision that adds an owner starts its lookup, one that changes the targets of an owner
    /// starts it again with no set, and one that takes an owner away drops its slot.
    #[tokio::test]
    async fn the_task_follows_the_owners_of_the_revision_in_force() {
        let service = serving(
            "@ IN ANAME host.example.test.\nold IN ANAME host.example.test.\n\
             host IN A 192.0.2.10\nother IN A 192.0.2.20\n",
            30,
        );
        let mut task = Task::default();
        turn(&service, &mut task).await;
        assert!(service.flattened().get(&key("old.example.test")).is_some());

        revise(
            &service,
            1,
            "@ IN ANAME other.example.test.\nnew IN ANAME host.example.test.\n\
             host IN A 192.0.2.10\nother IN A 192.0.2.20\n",
            30,
        );
        task.follow(&service, Instant::now());
        assert!(!task.owners.contains_key(&key("old.example.test")));
        let unused = FlatSet::read(Vec::new(), Vec::new(), Instant::now(), Ttl::ZERO);
        assert!(
            !service
                .flattened()
                .insert(&key("old.example.test"), service.revision(), unused),
            "the slot of a gone owner is gone"
        );
        assert!(task.owners[&key("new.example.test")].due <= Instant::now());
        assert_eq!(
            service.flattened().get(&key("example.test")),
            None,
            "new targets, no set"
        );
        turn(&service, &mut task).await;
        let set = service.flattened().get(&key("example.test")).unwrap();
        assert_eq!(set.a(), [Ipv4Addr::new(192, 0, 2, 20)]);
    }

    /// A lookup slower than nine tenths of the lifetime of its set starts the next one at once,
    /// because the set counts its lifetime from the read.
    #[test]
    fn a_slow_lookup_starts_the_next_one_at_once() {
        let service = serving("@ IN ANAME host.example.test.\nhost IN A 192.0.2.10\n", 30);
        let key = key("example.test");
        service.flattened().add(key.clone());
        let read_at = Instant::now();
        let mut owner = Owner::new(service.aname_owners().1[0].1.clone(), read_at);
        let read = || Outcome::Read {
            set: FlatSet::read(Vec::new(), Vec::new(), read_at, Ttl::new(30).unwrap()),
            read_at,
        };
        let ended = read_at + Duration::from_secs(40);
        owner.settle(
            &service,
            &key,
            (service.revision(), service.flattened().fence()),
            read(),
            ended,
        );
        assert_eq!(owner.due, ended);
        owner.settle(
            &service,
            &key,
            (service.revision(), service.flattened().fence()),
            read(),
            read_at + Duration::from_secs(1),
        );
        assert_eq!(owner.due, read_at + Duration::from_secs(27));
    }

    /// The task wakes for the earliest owner that does not run, and not at all with [`IN_FLIGHT`]
    /// lookups in flight, so a due owner it cannot start does not wake it again and again.
    #[tokio::test]
    async fn the_task_waits_for_a_lookup_to_end_rather_than_a_time_that_passed() {
        let service = serving(
            "@ IN ANAME host.example.test.\nwww IN ANAME host.example.test.\n\
             host IN A 192.0.2.10\n",
            30,
        );
        let now = Instant::now();
        let mut task = Task::default();
        task.follow(&service, now);
        task.owners.get_mut(&key("www.example.test")).unwrap().due = now + Duration::from_secs(5);
        pending(&mut task, key("example.test"));
        assert_eq!(task.next_wake(), Some(now + Duration::from_secs(5)));
        for _ in 1..IN_FLIGHT {
            pending(&mut task, key("other.example.test"));
        }
        assert_eq!(task.next_wake(), None);
    }

    /// A lookup reads the records of the chain alone: the address at its end, and its lifetime. An
    /// address of another name stays out of the set, and an address record of another name does
    /// not hide the denial at the end of the chain.
    #[tokio::test]
    async fn a_record_off_the_chain_neither_answers_nor_hides_a_denial() {
        let service = serving(
            "@ IN ANAME www.example.test.\nwww 3600 IN CNAME host\nhost 3600 IN A 192.0.2.10\n\
             other 3600 IN A 192.0.2.99\nother 3600 IN AAAA 2001:db8::99\n",
            30,
        );
        let mut task = Task::default();
        let before = Instant::now();
        turn(&service, &mut task).await;
        let set = service.flattened().get(&key("example.test")).unwrap();
        assert_eq!(set.a(), [Ipv4Addr::new(192, 0, 2, 10)]);
        assert!(set.aaaa().is_empty());
        let ttl = set.ttl_at(Instant::now()).unwrap().seconds();
        assert!(
            counts_down(ttl, 30, before),
            "the denial of host decides: {ttl}"
        );
    }

    /// The task as the binary runs it: it writes the set of an owner, follows a revision that
    /// changes the address of the target, and drops the slot of an owner that a revision takes
    /// away.
    #[tokio::test]
    async fn the_task_follows_revisions_as_it_runs() {
        // Records of two seconds, so the task looks up again within two seconds and reads the
        // revision in force then. A reload alone does not wake the task: `Live` does that in the
        // binary.
        let lines = |address: &str| {
            format!("@ IN ANAME host.example.test.\nhost 2 IN A {address}\nhost 2 IN AAAA ::1\n")
        };
        let service = serving(&lines("192.0.2.10"), 2);
        let live = Arc::new(config::Live::starting());
        let before = Instant::now();
        watch(service.clone(), Arc::clone(&live), Arc::default());
        let owner = key("example.test");
        let reads = |address: Ipv4Addr| read_by(&service, owner.clone(), address);
        // A set of two seconds keeps them: it is not of the class of lifetime zero.
        let set = reads(Ipv4Addr::new(192, 0, 2, 10)).await;
        assert!(set.expires() >= before + Duration::from_secs(2));

        revise(&service, 1, &lines("192.0.2.11"), 2);
        reads(Ipv4Addr::new(192, 0, 2, 11)).await;

        revise(&service, 2, "host 2 IN A 192.0.2.11\n", 2);
        let until = Instant::now() + Duration::from_secs(10);
        let unused = FlatSet::read(Vec::new(), Vec::new(), Instant::now(), Ttl::ZERO);
        while service.flattened().insert(&owner, 2, unused.clone()) {
            assert!(Instant::now() < until, "the slot of a gone owner stayed");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        drop(live);
    }

    /// A published revision wakes the task at once. The first owner has records of five minutes,
    /// so the task sleeps for four and a half, and only the signal of `Live` can make it read the
    /// owner that the revision adds.
    #[tokio::test]
    async fn a_published_revision_wakes_the_task() {
        let first = "@ IN ANAME host.example.test.
host IN A 192.0.2.10
host IN AAAA ::1
";
        let service = serving(first, 300);
        let live = Arc::new(config::Live::starting());
        watch(service.clone(), Arc::clone(&live), Arc::default());
        read_by(&service, key("example.test"), Ipv4Addr::new(192, 0, 2, 10)).await;

        let second = format!(
            "{first}www IN ANAME other.example.test.
other IN A 192.0.2.20
"
        );
        let snapshot = config::Snapshot::new(
            1,
            config::Node::default(),
            config::Server::default(),
            config::Blocking::default(),
            config::clients::Checked::default(),
            std::collections::BTreeMap::new(),
            zones_of(&second, 300),
        );
        live.publish_after(snapshot, |_| revise(&service, 1, &second, 300));
        read_by(
            &service,
            key("www.example.test"),
            Ipv4Addr::new(192, 0, 2, 20),
        )
        .await;
    }

    /// Each lookup counts once in `dns_aname_refreshes_total`, by its result.
    ///
    /// A plain test rather than `#[tokio::test]`, because the recorder is installed for this
    /// thread.
    #[test]
    fn each_lookup_counts_by_its_result() {
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        let service = serving("@ IN ANAME host.example.test.\nhost IN A 192.0.2.10\n", 30);
        let key = key("example.test");
        service.flattened().add(key.clone());
        let now = Instant::now();
        let mut owner = Owner::new(service.aname_owners().1[0].1.clone(), now);
        let read = || Outcome::Read {
            set: FlatSet::read(Vec::new(), Vec::new(), now, Ttl::new(30).unwrap()),
            read_at: now,
        };
        metrics::with_local_recorder(&recorder, || {
            let revision = service.revision();
            owner.settle(
                &service,
                &key,
                (revision, service.flattened().fence()),
                read(),
                now,
            );
            owner.settle(
                &service,
                &key,
                (revision, service.flattened().fence()),
                read(),
                now,
            );
            owner.settle(
                &service,
                &key,
                (revision, service.flattened().fence()),
                Outcome::Failed(Failure::Panicked),
                now,
            );
            owner.settle(
                &service,
                &key,
                (revision, service.flattened().fence()),
                Outcome::Skipped,
                now,
            );
        });
        let text = handle.render();
        for line in [
            r#"dns_aname_refreshes_total{result="ok"} 2"#,
            r#"dns_aname_refreshes_total{result="failed"} 1"#,
            r#"dns_aname_refreshes_total{result="skipped"} 1"#,
        ] {
            assert!(text.contains(line), "{line} in {text}");
        }
    }

    /// The first failed lookup of a streak logs one warning, with the owner, the target and the
    /// reason, and the next failures log nothing. The first lookup that reads a set again logs one
    /// line that the owner recovered.
    #[test]
    fn a_streak_of_failed_lookups_logs_once_and_its_end_once() {
        let service = serving("@ IN ANAME none.example.test.\n", 30);
        let key = key("example.test");
        service.flattened().add(key.clone());
        let aname = service.aname_owners().1[0].1.clone();
        let mut owner = Owner::new(aname.clone(), Instant::now());
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime");
        let kept = Kept::default();
        let logged = || kept.text();
        let subscriber = kept.subscriber(tracing::Level::INFO);
        let revision = service.revision();
        tracing::subscriber::with_default(subscriber, || {
            for _ in 0..3 {
                let outcome = runtime.block_on(flatten(&service, &key, &aname));
                assert!(matches!(outcome, Outcome::Failed(_)));
                owner.settle(
                    &service,
                    &key,
                    (revision, service.flattened().fence()),
                    outcome,
                    Instant::now(),
                );
            }
            let text = logged();
            assert_eq!(text.lines().count(), 1, "{text}");
            for word in ["WARN", "example.test.", "none.example.test.", "NXDOMAIN"] {
                assert!(text.contains(word), "{word} in {text}");
            }
            let read = Outcome::Read {
                set: FlatSet::read(
                    Vec::new(),
                    Vec::new(),
                    Instant::now(),
                    Ttl::new(30).unwrap(),
                ),
                read_at: Instant::now(),
            };
            owner.settle(
                &service,
                &key,
                (revision, service.flattened().fence()),
                read,
                Instant::now(),
            );
        });
        let text = logged();
        assert_eq!(text.lines().count(), 2, "{text}");
        let last = text.lines().last().unwrap_or_default();
        assert!(last.contains("INFO") && last.contains("failed=3"), "{last}");
    }

    /// What [`Kept`] keeps does not depend on which thread met a callsite first: a callsite that a
    /// thread with no subscriber meets first, while a test logs, still logs for that test. This is
    /// how the two tests of the log above failed in about one full run in twelve.
    #[test]
    fn kept_logs_a_callsite_that_another_thread_met_first() {
        fn warn() {
            tracing::warn!("a callsite of this test alone");
        }
        let kept = Kept::default();
        tracing::subscriber::with_default(kept.subscriber(tracing::Level::WARN), || {
            std::thread::spawn(warn).join().expect("the other thread");
            warn();
        });
        let text = kept.text();
        assert_eq!(text.lines().count(), 1, "{text}");
    }

    /// A panic logs an error of its own, so it does not stand for the warning of the streak: the
    /// first failure of a target after it still warns.
    #[test]
    fn a_panic_leaves_the_warning_to_the_failure_of_a_target() {
        let service = serving("@ IN ANAME host.example.test.\nhost IN A 192.0.2.10\n", 30);
        let key = key("example.test");
        service.flattened().add(key.clone());
        let now = Instant::now();
        let mut owner = Owner::new(service.aname_owners().1[0].1.clone(), now);
        let revision = service.revision();
        let kept = Kept::default();
        tracing::subscriber::with_default(kept.subscriber(tracing::Level::WARN), || {
            let panicked = Outcome::Failed(Failure::Panicked);
            owner.settle(
                &service,
                &key,
                (revision, service.flattened().fence()),
                panicked,
                now,
            );
            assert_eq!(
                kept.text(),
                "",
                "a panic logs its error where it ends, not here"
            );
            let answered = Failure::Answered {
                target: Name::from_text("host.example.test").unwrap(),
                qtype: RecordType::A,
                rcode: Rcode::SERVFAIL,
            };
            owner.settle(
                &service,
                &key,
                (revision, service.flattened().fence()),
                Outcome::Failed(answered),
                now,
            );
        });
        let text = kept.text();
        assert_eq!(text.lines().count(), 1, "{text}");
        for word in ["WARN", "host.example.test.", "SERVFAIL"] {
            assert!(text.contains(word), "{word} in {text}");
        }
        assert_eq!(owner.failures, 2);
    }

    /// A lookup of a revision that the last reload did not hand over counts nothing, writes
    /// nothing, and makes the next lookup due at once.
    #[test]
    fn a_lookup_of_another_revision_counts_nothing() {
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        let service = serving("@ IN ANAME host.example.test.\nhost IN A 192.0.2.10\n", 30);
        let key = key("example.test");
        service.flattened().add(key.clone());
        let now = Instant::now();
        let mut owner = Owner::new(service.aname_owners().1[0].1.clone(), now);
        owner.due = now + Duration::from_secs(60);
        let other = service.revision() + 1;
        metrics::with_local_recorder(&recorder, || {
            owner.settle(
                &service,
                &key,
                (other, service.flattened().fence()),
                Outcome::Failed(Failure::Panicked),
                now,
            );
        });
        assert_eq!(owner.due, now);
        assert_eq!(owner.failures, 0);
        assert!(!handle.render().contains("dns_aname_refreshes_total"));
    }

    /// `dns_aname_sets` counts the owners of the revision by the state of their set. A set past its
    /// lifetime is fresh while its next lookup has time, and stale after a failed lookup. An owner
    /// with no set, or with a set past its stale limit, is missing.
    #[test]
    fn the_sets_count_by_their_state() {
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        let service = serving(
            "@ IN ANAME host.example.test.\na IN ANAME host.example.test.\n\
             b IN ANAME host.example.test.\nc IN ANAME host.example.test.\n\
             host IN A 192.0.2.10\n",
            30,
        );
        let now = Instant::now();
        let mut task = Task::default();
        task.follow(&service, now);
        let revision = service.revision();
        let set = FlatSet::read(Vec::new(), Vec::new(), now, Ttl::new(60).unwrap());
        let flattened = service.flattened();
        assert!(flattened.insert(&key("example.test"), revision, set.clone()));
        assert!(flattened.insert(
            &key("a.example.test"),
            revision,
            set.clone().with_failed(true)
        ));
        let dropped = FlatSet::new(Vec::new(), Vec::new(), now, now);
        assert!(flattened.insert(&key("b.example.test"), revision, dropped));
        metrics::with_local_recorder(&recorder, || {
            task.report(&service, now + Duration::from_secs(61));
        });
        let text = handle.render();
        for line in [
            r#"dns_aname_sets{state="fresh"} 1"#,
            r#"dns_aname_sets{state="stale"} 1"#,
            r#"dns_aname_sets{state="missing"} 2"#,
        ] {
            assert!(text.contains(line), "{line} in {text}");
        }
        metrics::with_local_recorder(&recorder, || task.report(&service, now));
        let text = handle.render();
        for line in [
            r#"dns_aname_sets{state="fresh"} 2"#,
            r#"dns_aname_sets{state="stale"} 0"#,
            r#"dns_aname_sets{state="missing"} 2"#,
        ] {
            assert!(text.contains(line), "{line} in {text}");
        }
    }

    /// A set of 5 seconds is looked up again after 4.5 seconds, one of an hour or more after an
    /// hour, and one of lifetime zero after a second.
    #[test]
    fn the_next_lookup_is_at_nine_tenths_of_the_lifetime() {
        let wait = |millis| wait_after_read(Duration::from_millis(millis));
        assert_eq!(wait(5_000), Duration::from_millis(4_500));
        assert_eq!(wait(100_000), Duration::from_secs(90));
        assert_eq!(wait(86_400_000), LONGEST_READ_WAIT);
        assert_eq!(wait(1_999), Duration::from_micros(1_799_100));
        assert_eq!(wait(0), SHORTEST_READ_WAIT);
        assert_eq!(wait(1_000), SHORTEST_READ_WAIT);
    }

    /// A lookup of a target of five seconds is due again 4.5 seconds after the read.
    #[tokio::test]
    async fn a_target_of_five_seconds_is_looked_up_after_four_and_a_half() {
        let service = serving(
            "@ IN ANAME host.example.test.
host 5 IN A 192.0.2.10
host 5 IN AAAA ::1
",
            300,
        );
        let mut task = Task::default();
        let before = Instant::now();
        turn(&service, &mut task).await;
        let due = task.owners[&key("example.test")].due;
        assert!(due > before + Duration::from_millis(4_400));
        assert!(due <= Instant::now() + Duration::from_millis(4_500));
    }

    /// A failed lookup tries again after 30 seconds, then 60, 120 and 240, and never after more
    /// than five minutes. A skipped lookup tries again after a second, doubling to 30.
    #[test]
    fn a_lookup_that_did_not_read_waits_longer_each_time() {
        let waits: Vec<u64> = (1..=7)
            .map(|failures| wait_after_failure(failures).as_secs())
            .collect();
        assert_eq!(waits, [30, 60, 120, 240, 300, 300, 300]);
        let waits: Vec<u64> = (1..=8)
            .map(|skips| wait_after_skip(skips).as_secs())
            .collect();
        assert_eq!(waits, [1, 2, 4, 8, 16, 30, 30, 30]);
    }
}
