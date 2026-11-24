//! The RFC 5011 state of the root in `STATE_ROOT/trust-anchors.toml`: the read at a start, the
//! merge with the keys of this build, the write, and the anchor task that refreshes the root's key
//! set and writes the file after each refresh.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use dns_proto::{Dnskey, Ttl};
use metrics::{counter, gauge};
use pipeline::{DnsService, RootKeys, telemetry};
use resolver::{AnchorKey, Effect, KeyState, Observed, Support, Tracker};
use serde::{Deserialize, Serialize};
use tadoru_core::cached::Flush;
use tadoru_core::{AnchorProblem, AnchorReport, AnchorStates, ClockGate, PendingAnchor, RecordSet};
use toml::value::Datetime;

/// The target of the log events of this module: its path in the crate `tadoru`.
const TARGET: &str = "tadoru::anchors";

/// The file under the state root.
pub(crate) const FILE: &str = "trust-anchors.toml";
/// Where a start puts a file that does not read, so an operator can see what it held.
const DAMAGED: &str = "trust-anchors.toml.damaged";
/// The most the file can be. One key is under 600 bytes of text, and the bounds of the tracker
/// allow 28 keys, so a file past this is one this build did not write.
const LIMIT: u64 = 64 * 1024;
/// Readable by the service account and its group, as the configuration is. Nothing in it is
/// secret, and it is nobody else's business.
const MODE: u32 = 0o640;
/// The two lines above the first key, for the operator who opens the file.
const HEADER: &str = "# Written by Tadoru. It says which root keys this server trusts, and which \
                      it waits on (RFC 5011).\n# Delete it to start again from the keys built into \
                      the server.\n";

/// How often the task reads the gate while the clock is not trusted, as the NTA task does.
const UNTRUSTED: Duration = Duration::from_secs(1);
/// How often the binary writes the published report into [`telemetry::TRUST_ANCHOR_KEYS`].
const SAMPLED: Duration = Duration::from_secs(10);

/// The times of the anchor task, which the file carries and the tracker does not.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Attempts {
    last: Option<SystemTime>,
    next: Option<SystemTime>,
}

/// What a start read: the tracker, the times of the file, and whether the file was damaged.
#[derive(Debug)]
pub(crate) struct Opened {
    pub(crate) tracker: Tracker,
    attempts: Attempts,
    /// The floored wall clock of the start, for a report with no success yet.
    started: SystemTime,
    damaged: bool,
}

/// The file as TOML. A field this build does not know is ignored, so a newer build can add one.
#[derive(Debug, Serialize, Deserialize)]
struct Text {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    deleted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_attempt: Option<Datetime>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_success: Option<Datetime>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    next_attempt: Option<Datetime>,
    /// In seconds.
    original_ttl: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    signature_expiration: Option<Datetime>,
    #[serde(default, rename = "key")]
    keys: Vec<Entry>,
}

/// One `[[key]]`.
#[derive(Debug, Serialize, Deserialize)]
struct Entry {
    /// For a reader. A read computes it again, and a tag that differs is damage.
    tag: u16,
    /// The DNSKEY record data in the text form of RFC 4034 section 2.2, with the flags 257.
    dnskey: String,
    state: State,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    first_seen: Option<Datetime>,
    /// In seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hold_down: Option<u64>,
    /// In seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    credit: Option<u64>,
    /// The tags of the anchors that validated the sets that held the key.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    introduced_by: Vec<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    absent_since: Option<Datetime>,
}

/// The word for each state of RFC 5011 section 4 that the tracker holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum State {
    Pending,
    Valid,
    Missing,
    Revoked,
    Removed,
}

/// The tracker this start runs with.
///
/// With no file, the keys built into the server. With a file, what it holds, merged with the build.
/// A file that does not read is renamed to `trust-anchors.toml.damaged`, and the start goes on
/// from the build, and [`Opened`] says so. The start writes the file where there was none, where
/// it was damaged, or where the merge changed a key. `now` is the floored wall clock. The times of
/// the file go to the anchor task.
pub(crate) fn open(state_root: &Path, now: SystemTime) -> Opened {
    let path = state_root.join(FILE);
    let (mut tracker, attempts, fresh, damaged) = match read(&path) {
        Ok(Some((tracker, attempts))) => (tracker, attempts, false, false),
        Ok(None) => (Tracker::seeded(now), Attempts::default(), true, false),
        Err(damage) => {
            let aside = state_root.join(DAMAGED);
            match std::fs::rename(&path, &aside) {
                Ok(()) => tracing::warn!(
                    target: TARGET,
                    %damage,
                    file = %aside.display(),
                    "the trust anchor file is damaged, so the server starts from its built-in keys"
                ),
                // The write below replaces the file all the same, so only the copy is lost.
                Err(error) => tracing::warn!(
                    target: TARGET,
                    %damage,
                    %error,
                    "the trust anchor file is damaged and cannot be set aside, so the server \
                     starts from its built-in keys"
                ),
            }
            (Tracker::seeded(now), Attempts::default(), true, true)
        }
    };
    let merged = tracker.merge_built_in(now);
    if (fresh || merged)
        && let Err(error) = config::atomic::write(&path, &write(&tracker, attempts), MODE)
    {
        // The tracker in memory is the same either way. The next write of the anchor task tries
        // again, and a start before that reads what this one read.
        tracing::warn!(target: TARGET, %error, "the trust anchor file cannot be written");
    }
    // Every built-in key past its `valid_until`, or a file where each key is revoked and the
    // trust point is not marked deleted. Validation then fails closed, and this says why.
    if !tracker.is_deleted() && tracker.trusted_keys().is_empty() {
        tracing::warn!(
            target: TARGET,
            file = %path.display(),
            "no root key is trusted, so every answer that validation checks fails until a new build or file"
        );
    }
    Opened {
        tracker,
        attempts,
        started: now,
        damaged,
    }
}

/// The first report of a start, before any refresh: no problem yet, and a stale time counted from
/// the start where the file names no success.
pub(crate) fn first_report(opened: &Opened) -> AnchorReport {
    report(&opened.tracker, opened.started, None, opened.damaged)
}

/// The report of `tracker` for the health endpoint. `started` is when this process started, which
/// counts in place of a success before the first one. A time past the range of the clock reads as
/// the time it starts from.
fn report(
    tracker: &Tracker,
    started: SystemTime,
    problem: Option<AnchorProblem>,
    damaged: bool,
) -> AnchorReport {
    let last_success = tracker.last_success();
    let base = last_success.unwrap_or(started);
    let stale_at = base
        .checked_add(3 * tracker.refresh_after(base))
        .unwrap_or(base);
    let mut states = AnchorStates::default();
    for (_, state) in tracker.keys() {
        let count = match state {
            KeyState::AddPend { .. } => &mut states.pending,
            KeyState::Valid => &mut states.valid,
            KeyState::Missing => &mut states.missing,
            KeyState::Revoked { .. } => &mut states.revoked,
            KeyState::Removed => &mut states.removed,
        };
        *count += 1;
    }
    let pending = tracker
        .keys()
        .iter()
        .filter_map(|(key, state)| match state {
            KeyState::AddPend {
                first_seen,
                hold_down,
                credit,
                ..
            } => {
                // The credit counts up to the last success, so the rest of the hold-down starts
                // there.
                let from = last_success.unwrap_or(*first_seen);
                Some(PendingAnchor {
                    tag: key.tag(),
                    trusted_from: from
                        .checked_add(hold_down.saturating_sub(*credit))
                        .unwrap_or(from),
                })
            }
            _ => None,
        })
        .collect();
    AnchorReport {
        trusted: tracker.anchors().tags(),
        pending,
        deleted: tracker.is_deleted(),
        last_success,
        stale_at,
        problem,
        damaged,
        states,
    }
}

/// Write the key counts of the report in `published` into [`telemetry::TRUST_ANCHOR_KEYS`] at each
/// tick of `every`, which is [`SAMPLED`] outside the tests. The tracker holds 28 keys at the most,
/// so the cast loses nothing.
///
/// On a clock rather than at each refresh, as the other gauges of the binary are. The exporter can
/// start at a later revision, and a refresh runs about once a day.
#[allow(clippy::cast_precision_loss)]
fn sample(published: Arc<ArcSwap<AnchorReport>>, every: Duration) {
    tokio::spawn(async move {
        let mut every = tokio::time::interval(every);
        loop {
            every.tick().await;
            for (state, count) in published.load().states.labelled() {
                gauge!(telemetry::TRUST_ANCHOR_KEYS, "state" => state).set(count as f64);
            }
        }
    });
}

/// What the configuration treats as a supported algorithm, for the validator and for the tracker.
pub(crate) fn support(server: &config::Server) -> Support {
    Support::new(match server.dnssec_sha1() {
        config::Sha1::Insecure => resolver::Sha1::Insecure,
        config::Sha1::Validate => resolver::Sha1::Validate,
    })
}

/// The anchor task: it refreshes the root's DNSKEY set by RFC 5011, writes the file after each
/// refresh, and puts a change of the anchors in force.
///
/// It asks only while validation is on and the clock gate trusts the clock. The first refresh runs
/// at once where the file names no next attempt, or one in the past. Otherwise it waits for that
/// attempt, and never longer than one refresh interval, so a file written under a clock far ahead
/// does not hold the task back. The wait is on the monotonic clock, so a jump of the wall clock
/// does not move it.
///
/// The fetch waits on the network, so it runs on the runtime. The observation, the write and the
/// flush run on the blocking pool, as the flushes of the NTA task do. The receiver is taken before
/// the task starts, so a revision published between the spawn and the first read still wakes it.
///
/// `report` holds the [`first_report`] of `opened`, and the task publishes a new one after each
/// refresh.
pub(crate) fn watch(
    state_root: &Path,
    opened: Opened,
    report: Arc<ArcSwap<AnchorReport>>,
    anchors: Arc<resolver::Anchors>,
    service: DnsService,
    live: Arc<config::Live>,
    clock: Arc<ClockGate>,
) {
    let mut revisions = live.changed();
    sample(Arc::clone(&report), SAMPLED);
    let Opened {
        tracker,
        attempts,
        started,
        damaged,
    } = opened;
    let mut task = Task {
        path: state_root.join(FILE),
        due: Instant::now() + first_wait(&tracker, attempts.next, SystemTime::now()),
        tracker,
        attempts,
        validated: None,
        anchors,
        report,
        started,
        damaged,
    };
    tokio::spawn(async move {
        loop {
            let snapshot = live.snapshot();
            let on = snapshot.revision != config::Live::NOTHING_PUBLISHED
                && snapshot.server.dnssec_validation();
            let at = Instant::now();
            let wake = if !on {
                None
            } else if clock.clock(SystemTime::now(), at).grace() {
                Some(UNTRUSTED)
            } else if at < task.due {
                Some(task.due.saturating_duration_since(at))
            } else {
                task = refresh(task, &service, &live).await;
                continue;
            };
            let slept = async {
                match wake {
                    Some(wake) => tokio::time::sleep(wake).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                () = slept => {}
                changed = revisions.changed() => {
                    if changed.is_err() {
                        tracing::info!(target: TARGET, "the anchor task stopped, because no revision can follow");
                        return;
                    }
                }
            }
        }
    });
}

/// How long the first refresh after a start waits: nothing where `next` is `None` or in the past,
/// and one refresh interval at the most.
fn first_wait(tracker: &Tracker, next: Option<SystemTime>, now: SystemTime) -> Duration {
    next.and_then(|next| next.duration_since(now).ok())
        .map_or(Duration::ZERO, |left| left.min(tracker.refresh_after(now)))
}

/// What the anchor task holds between two refreshes.
#[derive(Debug, Clone)]
struct Task {
    path: PathBuf,
    tracker: Tracker,
    attempts: Attempts,
    /// When the next refresh is due.
    due: Instant,
    /// When the last validated set of this process arrived, for the credit of a pending key.
    validated: Option<Instant>,
    anchors: Arc<resolver::Anchors>,
    /// What the health endpoint reads. The task is the one writer.
    report: Arc<ArcSwap<AnchorReport>>,
    /// When this process started, for a report with no success yet.
    started: SystemTime,
    /// Whether the start found the file damaged. The report keeps saying so until a restart.
    damaged: bool,
}

/// One refresh: the fetch, then [`Task::settle`] on the blocking pool.
///
/// A fetch that did not start is not an attempt. It changes neither the tracker nor the file, and
/// the task tries again at the retry time. The algorithm support is read after the fetch, so a
/// reload of `dnssec_sha1` while it waits applies to this set.
async fn refresh(mut task: Task, service: &DnsService, live: &config::Live) -> Task {
    let fetched = match service.root_keys().await {
        RootKeys::Skipped => {
            let retry = task.tracker.retry_after(SystemTime::now());
            tracing::debug!(target: TARGET, ?retry, "the anchor task did not ask for the root's keys");
            task.due = Instant::now() + retry;
            task.publish(Some(AnchorProblem::Skipped));
            return task;
        }
        RootKeys::Failed => None,
        RootKeys::Fetched(set) => Some(set),
    };
    let support = support(&live.snapshot().server);
    let flusher = service.clone();
    blocking(task, move |task| {
        task.settle(
            fetched.as_ref(),
            SystemTime::now(),
            Instant::now(),
            support,
            &flusher,
        );
    })
    .await
}

/// Run `settle` on `task` on the blocking pool. A `settle` that panics keeps the task as it was
/// before, and the task tries again at the retry time.
async fn blocking(task: Task, settle: impl FnOnce(&mut Task) + Send + 'static) -> Task {
    let kept = task.clone();
    let settled = tokio::task::spawn_blocking(move || {
        let mut task = task;
        settle(&mut task);
        task
    })
    .await;
    match settled {
        Ok(task) => task,
        Err(_) => {
            // A panic inside a change leaves it open, and an open change stops every later cache
            // snapshot, which is the safe side: the flush that goes with it did not run.
            tracing::error!(
                target: TARGET,
                "the anchor task failed a refresh and tries again later. If the anchors changed, no \
                 cache snapshot is written until a restart"
            );
            let mut task = kept;
            task.due = Instant::now() + task.tracker.retry_after(SystemTime::now());
            task
        }
    }
}

impl Task {
    /// Store the report of the tracker as it is now, with `problem`, for the health endpoint, and
    /// count the refresh in [`telemetry::TRUST_ANCHOR_REFRESHES`]. `None` is a refresh that
    /// validated.
    fn publish(&self, problem: Option<AnchorProblem>) {
        let outcome = problem.map_or("validated", AnchorProblem::as_str);
        counter!(telemetry::TRUST_ANCHOR_REFRESHES, "outcome" => outcome).increment(1);
        self.report.store(Arc::new(report(
            &self.tracker,
            self.started,
            problem,
            self.damaged,
        )));
    }

    /// Apply one fetch at `now`, and `at` on the monotonic clock: `fetched` is the root's key set,
    /// or `None` where no set came back.
    ///
    /// The tracker observes the set, and the file is written, validated or not. The report for the
    /// health endpoint follows. Then a change of the anchors is published, and a lost anchor
    /// flushes the whole cache before the change ends.
    /// The write comes first, so a crash after it still knows a revocation. A write that fails
    /// still publishes, because the tracker in memory is what the task knows.
    fn settle(
        &mut self,
        fetched: Option<&RecordSet>,
        now: SystemTime,
        at: Instant,
        support: Support,
        service: &DnsService,
    ) {
        let before = self.tracker.clone();
        let elapsed = self
            .validated
            .map(|last| at.saturating_duration_since(last));
        let observed = fetched.map(|set| self.tracker.observe(now, elapsed, set, support));
        let interval = match observed {
            Some(Observed::Validated(_)) => {
                self.validated = Some(at);
                self.tracker.refresh_after(now)
            }
            _ => self.tracker.retry_after(now),
        };
        self.due = at + interval;
        self.attempts = Attempts {
            last: Some(now),
            next: now.checked_add(interval),
        };
        if let Err(error) =
            config::atomic::write(&self.path, &write(&self.tracker, self.attempts), MODE)
        {
            tracing::error!(target: TARGET, %error, "the trust anchor file cannot be written, so a restart forgets this refresh");
        }
        let problem = match observed {
            None => Some(AnchorProblem::NoKeySet),
            Some(Observed::Unvalidated(_)) => Some(AnchorProblem::Unsigned),
            Some(Observed::Spent(_)) => Some(AnchorProblem::Budget),
            Some(Observed::Validated(_)) => None,
        };
        self.publish(problem);
        match observed {
            None => tracing::info!(
                target: TARGET,
                ?interval,
                "no root key set came back, so the anchor task asks again later"
            ),
            Some(Observed::Spent(limit)) => tracing::warn!(
                target: TARGET,
                ?limit,
                "a check of the root's key set ran out of its crypto budget, so nothing changed"
            ),
            Some(Observed::Unvalidated(_)) => tracing::warn!(
                target: TARGET,
                "no trusted key signed the root's key set, so only a revocation in it applied"
            ),
            Some(Observed::Validated(_)) => {}
        }
        let (old, new) = (before.anchors(), self.tracker.anchors());
        if old.to_bytes() == new.to_bytes() {
            return;
        }
        // Everything that can be worked out comes before the change begins, so that only the store
        // and the flush run while it is open.
        let lost = lost(&before, &self.tracker);
        let change = self.anchors.change();
        change.store(new);
        if lost {
            service.flush(&Flush::All);
            tracing::warn!(
                target: TARGET,
                deleted = self.tracker.is_deleted(),
                "a root key revoked itself, so it is no longer trusted and the cache was flushed"
            );
        } else if matches!(observed, Some(Observed::Validated(Effect::Added))) {
            tracing::info!(target: TARGET, "a new root key passed its hold-down, so it is trusted now");
        }
        change.finish();
    }
}

/// Whether `after` trusts less than `before`: a key `before` trusted that `after` does not, or a
/// trust point deleted. Every secure answer in the cache descends from a root key set that one of
/// the old anchors proved, possibly the one gone.
fn lost(before: &Tracker, after: &Tracker) -> bool {
    let kept = after.trusted_keys();
    (after.is_deleted() && !before.is_deleted())
        || before.trusted_keys().iter().any(|key| !kept.contains(key))
}

/// The tracker and the times the file holds, or `None` where there is no file.
fn read(path: &Path) -> Result<Option<(Tracker, Attempts)>, String> {
    let bytes = match crate::snapshots::read_within(path, LIMIT) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return Ok(None),
        Err(crate::snapshots::Unread::TooLarge) => {
            return Err(format!("it is larger than {LIMIT} bytes"));
        }
        Err(crate::snapshots::Unread::Io(error)) => return Err(error.to_string()),
    };
    let text = std::str::from_utf8(&bytes).map_err(|_| "it is not UTF-8".to_owned())?;
    let file: Text =
        toml::from_str(text).map_err(|error| config::error::unread_at(text, &error))?;
    parse(file).map(Some)
}

/// The tracker the TOML names, where each key and each time reads, and the tracker takes them.
fn parse(file: Text) -> Result<(Tracker, Attempts), String> {
    let mut keys = Vec::with_capacity(file.keys.len());
    for entry in &file.keys {
        let dnskey = Dnskey::from_text(&entry.dnskey)
            .ok_or_else(|| format!("key {} is not DNSKEY text", entry.tag))?;
        let key = AnchorKey::of(&dnskey);
        // A key with other flags or another protocol is not what this build writes. The flags
        // change the tag, so the tag test below cannot pass for such a key either.
        if dnskey != key.dnskey() {
            return Err(format!("key {} does not have the flags 257", entry.tag));
        }
        if key.tag() != entry.tag {
            return Err(format!(
                "key {} has the tag {}, not the tag the file gives it",
                entry.tag,
                key.tag()
            ));
        }
        keys.push(key);
    }
    let trusted: Vec<&AnchorKey> = keys
        .iter()
        .zip(&file.keys)
        .filter(|(_, entry)| matches!(entry.state, State::Valid | State::Missing))
        .map(|(key, _)| key)
        .collect();
    let mut tracked = Vec::with_capacity(keys.len());
    for (key, entry) in keys.iter().zip(&file.keys) {
        let state = match entry.state {
            State::Valid => KeyState::Valid,
            State::Missing => KeyState::Missing,
            State::Removed => KeyState::Removed,
            State::Revoked => KeyState::Revoked {
                absent_since: optional(entry.absent_since.as_ref())?,
            },
            State::Pending => {
                let pending = |field: &str| format!("pending key {} has no {field}", entry.tag);
                let first_seen = entry
                    .first_seen
                    .as_ref()
                    .ok_or_else(|| pending("first_seen"))?;
                let hold_down = entry.hold_down.ok_or_else(|| pending("hold_down"))?;
                let credit = entry.credit.ok_or_else(|| pending("credit"))?;
                // A tag names every trusted key that has it. Two anchors can share a tag, and the
                // tracker then asks for both, which is what it wrote.
                let mut introduced_by: Vec<AnchorKey> = Vec::new();
                for tag in &entry.introduced_by {
                    let named: Vec<&&AnchorKey> = trusted
                        .iter()
                        .filter(|anchor| anchor.tag() == *tag)
                        .collect();
                    if named.is_empty() {
                        return Err(format!(
                            "pending key {} names {tag}, which is not a trusted key of the file",
                            entry.tag
                        ));
                    }
                    for anchor in named {
                        if !introduced_by.contains(anchor) {
                            introduced_by.push((*anchor).clone());
                        }
                    }
                }
                KeyState::AddPend {
                    first_seen: moment(first_seen)?,
                    hold_down: Duration::from_secs(hold_down),
                    credit: Duration::from_secs(credit),
                    introduced_by,
                }
            }
        };
        tracked.push((key.clone(), state));
    }
    let original_ttl = Ttl::new(file.original_ttl)
        .ok_or_else(|| format!("original_ttl {} is not a TTL", file.original_ttl))?;
    let tracker = Tracker::restore(
        tracked,
        file.deleted,
        optional(file.last_success.as_ref())?,
        original_ttl,
        optional(file.signature_expiration.as_ref())?,
    )
    .ok_or_else(|| "its keys are in states that RFC 5011 does not reach".to_owned())?;
    let attempts = Attempts {
        last: optional(file.last_attempt.as_ref())?,
        next: optional(file.next_attempt.as_ref())?,
    };
    Ok((tracker, attempts))
}

/// The moment a TOML date and time names, or the reason it names none.
fn moment(datetime: &Datetime) -> Result<SystemTime, String> {
    config::moment::from_datetime(datetime).map_err(|why| format!("{datetime}: {}", why.reason()))
}

fn optional(datetime: Option<&Datetime>) -> Result<Option<SystemTime>, String> {
    datetime.map(moment).transpose()
}

/// The file for this tracker, with its header.
fn write(tracker: &Tracker, attempts: Attempts) -> String {
    let keys = tracker
        .keys()
        .iter()
        .map(|(key, state)| {
            let mut entry = Entry {
                tag: key.tag(),
                dnskey: key.dnskey().to_string(),
                state: State::Valid,
                first_seen: None,
                hold_down: None,
                credit: None,
                introduced_by: Vec::new(),
                absent_since: None,
            };
            match state {
                KeyState::Valid => {}
                KeyState::Missing => entry.state = State::Missing,
                KeyState::Removed => entry.state = State::Removed,
                KeyState::Revoked { absent_since } => {
                    entry.state = State::Revoked;
                    entry.absent_since = absent_since.map(stamp);
                }
                KeyState::AddPend {
                    first_seen,
                    hold_down,
                    credit,
                    introduced_by,
                } => {
                    entry.state = State::Pending;
                    entry.first_seen = Some(stamp(*first_seen));
                    // Whole seconds. A credit rounded down waits one second more at the most.
                    entry.hold_down = Some(hold_down.as_secs());
                    entry.credit = Some(credit.as_secs());
                    entry.introduced_by = introduced_by.iter().map(AnchorKey::tag).collect();
                }
            }
            entry
        })
        .collect();
    let file = Text {
        deleted: tracker.is_deleted(),
        last_attempt: attempts.last.map(stamp),
        last_success: tracker.last_success().map(stamp),
        next_attempt: attempts.next.map(stamp),
        original_ttl: tracker.original_ttl().seconds(),
        signature_expiration: tracker.signature_expiration().map(stamp),
        keys,
    };
    // Every field is a number, a string, a date or a list of them, so this does not fail. An empty
    // body still leaves the header, and the read after it refuses the file rather than trusting it.
    let body = toml::to_string(&file).unwrap_or_default();
    format!("{HEADER}{body}")
}

/// A moment in whole seconds, as the file writes it.
fn stamp(at: SystemTime) -> Datetime {
    let seconds = at
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    config::moment::to_datetime(UNIX_EPOCH + Duration::from_secs(seconds))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    const DAY: u64 = 86_400;

    /// 2026-09-29, in whole seconds, so a time reads back as it was written.
    fn today() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_790_640_000)
    }

    fn built_in() -> Vec<AnchorKey> {
        resolver::ROOT_ANCHORS
            .iter()
            .filter_map(resolver::BuiltIn::key)
            .collect()
    }

    /// A key of no build, with the flags 257.
    fn stranger(seed: u8) -> AnchorKey {
        AnchorKey::new(
            dns_proto::Algorithm::RSASHA256,
            vec![3, 1, 0, 1, seed, seed],
        )
    }

    fn file(root: &Path) -> String {
        std::fs::read_to_string(root.join(FILE)).unwrap()
    }

    /// A damaged file of the anchors is read as damaged by its line, never by a value of it, which
    /// the warning of the start logs whole. Break: the message of the parser kept.
    #[test]
    fn a_damaged_anchor_file_names_its_line_alone() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE);
        std::fs::write(&path, "deleted = \"hunter2\"\n").unwrap();
        let damage = read(&path).unwrap_err();
        assert_eq!(damage, "line 1 does not read");
    }

    /// The start logs a damaged anchor file by its line through the real forms of the log, text
    /// and JSON, and the value of the file stays out. The line of the damage
    /// is there, so the capture reads it. Break: the message of the parser kept.
    #[test]
    fn a_damaged_anchor_file_is_logged_by_its_line_alone() {
        for format in [config::LogFormat::Text, config::LogFormat::Json] {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(dir.path().join(FILE), "deleted = \"hunter2\"\n").unwrap();
            let said = crate::logging::logged_as(format, || {
                let opened = open(dir.path(), today());
                assert!(opened.damaged);
            });
            assert!(said.contains("the trust anchor file is damaged"), "{said}");
            assert!(said.contains("line 1 does not read"), "{said}");
            assert!(!said.contains("hunter2"), "{format:?}: {said}");
        }
    }

    /// A first start writes the built-in keys, each Valid, and a second start reads them back.
    /// Its first report trusts both, with no success, and turns stale three refresh intervals
    /// after the start.
    #[test]
    fn a_first_start_writes_the_built_in_keys() {
        let root = tempfile::tempdir().unwrap();
        let opened = open(root.path(), today());
        assert!(!opened.damaged);
        let first = first_report(&opened);
        assert_eq!(first.trusted, [20326, 38696]);
        assert_eq!(first.last_success, None);
        assert_eq!(
            first.stale_at,
            today() + 3 * opened.tracker.refresh_after(today())
        );
        assert!(first.ok(today()));
        let tracker = opened.tracker;
        assert_eq!(tracker, Tracker::seeded(today()));
        let text = file(root.path());
        assert!(text.starts_with(HEADER), "{text}");
        assert_eq!(text.matches("state = \"valid\"").count(), 2, "{text}");
        assert!(text.contains("tag = 20326"), "{text}");
        assert!(text.contains("tag = 38696"), "{text}");
        assert!(text.contains("original_ttl = 172800"), "{text}");
        assert_eq!(open(root.path(), today()).tracker, tracker);
    }

    /// Every state writes and reads back as it was, with the times of the task.
    #[test]
    fn a_tracker_reads_back_as_it_was_written() {
        let [first, second] = <[AnchorKey; 2]>::try_from(built_in()).unwrap();
        let tracker = Tracker::restore(
            vec![
                (first.clone(), KeyState::Valid),
                (second.clone(), KeyState::Missing),
                (
                    stranger(1),
                    KeyState::AddPend {
                        first_seen: today() - Duration::from_secs(3 * DAY),
                        hold_down: Duration::from_secs(30 * DAY),
                        credit: Duration::from_secs(3 * DAY),
                        introduced_by: vec![first, second],
                    },
                ),
                (
                    stranger(2),
                    KeyState::Revoked {
                        absent_since: Some(today() - Duration::from_secs(DAY)),
                    },
                ),
                (stranger(3), KeyState::Revoked { absent_since: None }),
                (stranger(4), KeyState::Removed),
            ],
            false,
            Some(today()),
            Ttl::new(172_800).unwrap(),
            Some(today() + Duration::from_secs(15 * DAY)),
        )
        .unwrap();
        let attempts = Attempts {
            last: Some(today()),
            next: Some(today() + Duration::from_secs(DAY)),
        };
        let text = write(&tracker, attempts);
        let file: Text = toml::from_str(&text).unwrap();
        assert_eq!(parse(file).unwrap(), (tracker, attempts), "{text}");
    }

    /// The file wins over the build: a built-in key the file holds as Revoked stays Revoked, and
    /// the start writes nothing, because nothing changed.
    #[test]
    fn a_revocation_in_the_file_holds_against_the_build() {
        let root = tempfile::tempdir().unwrap();
        let [first, second] = <[AnchorKey; 2]>::try_from(built_in()).unwrap();
        let tracker = Tracker::restore(
            vec![
                (first, KeyState::Revoked { absent_since: None }),
                (second, KeyState::Valid),
            ],
            false,
            None,
            Ttl::new(172_800).unwrap(),
            None,
        )
        .unwrap();
        let text = write(&tracker, Attempts::default());
        std::fs::write(root.path().join(FILE), &text).unwrap();
        assert_eq!(open(root.path(), today()).tracker, tracker);
        assert_eq!(file(root.path()), text);
        assert!(!root.path().join(DAMAGED).exists());
    }

    /// A file where each built-in key is revoked, with the trust point not deleted, trusts no key.
    /// It is not damage: the start keeps it, and validation fails closed.
    #[test]
    fn a_file_that_trusts_no_key_is_kept() {
        let root = tempfile::tempdir().unwrap();
        let keys = built_in()
            .into_iter()
            .map(|key| (key, KeyState::Revoked { absent_since: None }))
            .collect();
        let tracker =
            Tracker::restore(keys, false, None, Ttl::new(172_800).unwrap(), None).unwrap();
        let text = write(&tracker, Attempts::default());
        std::fs::write(root.path().join(FILE), &text).unwrap();
        let opened = open(root.path(), today()).tracker;
        assert!(opened.trusted_keys().is_empty());
        assert!(!opened.is_deleted());
        assert_eq!(file(root.path()), text);
        assert!(!root.path().join(DAMAGED).exists());
    }

    /// An upgrade brings a key: a file written before the build knew a key gains it as Valid, and
    /// the start writes the file again. The times the task wrote stay.
    #[test]
    fn a_start_adds_a_built_in_key_the_file_does_not_hold() {
        let root = tempfile::tempdir().unwrap();
        let [first, second] = <[AnchorKey; 2]>::try_from(built_in()).unwrap();
        let older = Tracker::restore(
            vec![(first.clone(), KeyState::Valid)],
            false,
            None,
            Ttl::new(172_800).unwrap(),
            None,
        )
        .unwrap();
        let attempts = Attempts {
            last: Some(today()),
            next: None,
        };
        std::fs::write(root.path().join(FILE), write(&older, attempts)).unwrap();
        let tracker = open(root.path(), today()).tracker;
        assert_eq!(
            tracker.keys(),
            &[(first, KeyState::Valid), (second, KeyState::Valid)]
        );
        let file: Text = toml::from_str(&file(root.path())).unwrap();
        assert_eq!(parse(file).unwrap(), (tracker, attempts));
    }

    /// Each kind of damage sets the file aside, and the start goes on from the build and writes
    /// a file that reads.
    #[test]
    fn a_damaged_file_is_set_aside() {
        let valid = write(&Tracker::seeded(today()), Attempts::default());
        let damaged = [
            "this is not toml [".to_owned(),
            valid.replace("tag = 20326", "tag = 20327"),
            valid.replace("\"257 3 8", "\"256 3 8"),
            valid.replace("\"257 3 8 AwEAAaz", "\"257 3 8 !!!"),
            valid.replace("original_ttl = 172800", "original_ttl = 4294967295"),
            valid.replace("state = \"valid\"", "state = \"trusted\""),
            format!("last_success = 2026-09-29T00:00:00\n{valid}"),
            // A deleted trust point that still has anchors is a state the tracker cannot reach.
            format!("deleted = true\n{valid}"),
        ];
        for text in damaged {
            let root = tempfile::tempdir().unwrap();
            std::fs::write(root.path().join(FILE), &text).unwrap();
            let opened = open(root.path(), today());
            assert_eq!(opened.tracker, Tracker::seeded(today()), "{text}");
            assert!(opened.damaged, "{text}");
            assert!(first_report(&opened).damaged, "{text}");
            assert_eq!(
                std::fs::read_to_string(root.path().join(DAMAGED)).unwrap(),
                text
            );
            assert_eq!(file(root.path()), valid, "{text}");
        }
    }

    /// A pending key that names an introducer that is not a trusted key of the file is damage, and
    /// so is one with no hold-down.
    #[test]
    fn a_pending_key_with_a_wrong_introducer_is_damage() {
        let [first, second] = <[AnchorKey; 2]>::try_from(built_in()).unwrap();
        let pending = Tracker::restore(
            vec![
                (first.clone(), KeyState::Valid),
                (second, KeyState::Revoked { absent_since: None }),
                (
                    stranger(1),
                    KeyState::AddPend {
                        first_seen: today(),
                        hold_down: Duration::from_secs(30 * DAY),
                        credit: Duration::ZERO,
                        introduced_by: vec![first],
                    },
                ),
            ],
            false,
            None,
            Ttl::new(172_800).unwrap(),
            None,
        )
        .unwrap();
        let text = write(&pending, Attempts::default());
        let read = |text: &str| parse(toml::from_str(text).unwrap());
        assert_eq!(read(&text).unwrap().0, pending);
        // Beside a good tag, so the list is not empty, which `Tracker::restore` refuses by itself.
        let revoked_introducer =
            text.replace("introduced_by = [20326]", "introduced_by = [20326, 38696]");
        assert!(read(&revoked_introducer).is_err(), "{revoked_introducer}");
        let unknown = text.replace("introduced_by = [20326]", "introduced_by = [20326, 1]");
        assert!(read(&unknown).is_err(), "{unknown}");
        let no_hold_down = text.replace("hold_down = 2592000\n", "");
        assert!(read(&no_hold_down).is_err(), "{no_hold_down}");
    }

    /// A link where the file is refused like any other damage, and the write replaces the link
    /// rather than writing through it.
    #[cfg(unix)]
    #[test]
    fn a_link_is_not_followed() {
        let root = tempfile::tempdir().unwrap();
        let elsewhere = root.path().join("elsewhere.toml");
        let valid = write(&Tracker::seeded(today()), Attempts::default());
        std::fs::write(&elsewhere, &valid).unwrap();
        std::os::unix::fs::symlink(&elsewhere, root.path().join(FILE)).unwrap();
        assert_eq!(open(root.path(), today()).tracker, Tracker::seeded(today()));
        assert!(
            std::fs::symlink_metadata(root.path().join(DAMAGED))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(
            std::fs::symlink_metadata(root.path().join(FILE))
                .unwrap()
                .is_file()
        );
        assert_eq!(std::fs::read_to_string(&elsewhere).unwrap(), valid);
    }

    /// A file past the size bound is damage, and the start does not read all of it.
    #[test]
    fn a_file_past_the_bound_is_damage() {
        let root = tempfile::tempdir().unwrap();
        let text = format!(
            "{}# {}\n",
            write(&Tracker::seeded(today()), Attempts::default()),
            "x".repeat(usize::try_from(LIMIT).unwrap())
        );
        std::fs::write(root.path().join(FILE), &text).unwrap();
        assert_eq!(open(root.path(), today()).tracker, Tracker::seeded(today()));
        assert!(root.path().join(DAMAGED).exists());
    }

    /// A whole second near the clock of this machine, which the signatures of `Signed` hold at, so
    /// a time reads back from the file as it was.
    fn about_now() -> SystemTime {
        let seconds = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        UNIX_EPOCH + Duration::from_secs(seconds)
    }

    /// A tracker that trusts the key of `root` alone.
    fn trusting(root: &resolver::testing::Signed) -> Tracker {
        Tracker::restore(
            vec![(AnchorKey::of(&root.dnskey), KeyState::Valid)],
            false,
            None,
            Ttl::new(172_800).unwrap(),
            None,
        )
        .unwrap()
    }

    fn set(records: Vec<dns_proto::Record<'static>>) -> RecordSet {
        let (keys, signatures) = records
            .into_iter()
            .partition(|record| record.record_type() == dns_proto::RecordType::DNSKEY);
        RecordSet::new(keys)
            .unwrap()
            .with_signatures(signatures)
            .unwrap()
    }

    fn task(path: PathBuf, tracker: Tracker) -> Task {
        Task {
            path,
            anchors: Arc::new(resolver::Anchors::new(tracker.anchors())),
            report: Arc::new(ArcSwap::from_pointee(report(
                &tracker,
                today(),
                None,
                false,
            ))),
            tracker,
            attempts: Attempts::default(),
            due: Instant::now(),
            validated: None,
            started: today(),
            damaged: false,
        }
    }

    /// The anchors the task put in force, where no change of them runs.
    fn in_force(task: &Task) -> Option<Vec<u8>> {
        task.anchors.unchanged(resolver::TrustAnchors::to_bytes)
    }

    /// The first refresh after a start waits for the next attempt the file names, and one refresh
    /// interval at the most. With no attempt named, or one in the past, it runs at once.
    #[test]
    fn the_first_refresh_waits_for_the_file() {
        let tracker = Tracker::seeded(today());
        let minute = Duration::from_secs(60);
        assert_eq!(first_wait(&tracker, None, today()), Duration::ZERO);
        assert_eq!(
            first_wait(&tracker, Some(today() - minute), today()),
            Duration::ZERO
        );
        assert_eq!(
            first_wait(&tracker, Some(today() + minute), today()),
            minute
        );
        let far = today() + Duration::from_secs(365 * DAY);
        assert_eq!(
            first_wait(&tracker, Some(far), today()),
            tracker.refresh_after(today()),
            "a file written under a clock far ahead"
        );
    }

    /// A set a trusted key signed moves the tracker, and the file says so. The next refresh is a
    /// refresh interval away, the anchors stay, and nothing is flushed.
    #[test]
    fn a_validated_set_is_written_and_waits_one_refresh() {
        let dir = tempfile::tempdir().unwrap();
        let root = resolver::testing::Signed::around_now(".");
        let mut task = task(dir.path().join(FILE), trusting(&root));
        let before = in_force(&task);
        let service = DnsService::new();
        let seen = service.flushes().seen();
        let (now, at) = (about_now(), Instant::now());
        task.settle(
            Some(&set(root.key_set())),
            now,
            at,
            Support::default(),
            &service,
        );
        let refresh = task.tracker.refresh_after(now);
        assert_eq!(task.tracker.last_success(), Some(now));
        assert_eq!(task.validated, Some(at));
        assert_eq!(task.due, at + refresh);
        let (read, attempts) = parse(toml::from_str(&file(dir.path())).unwrap()).unwrap();
        assert_eq!(read, task.tracker);
        assert_eq!(
            attempts,
            Attempts {
                last: Some(now),
                next: Some(now + refresh)
            }
        );
        assert_eq!(in_force(&task), before);
        assert!(!service.flushes().since(seen));
        let published = task.report.load();
        assert_eq!(published.trusted, task.tracker.anchors().tags());
        assert_eq!(published.last_success, Some(now));
        assert_eq!(published.stale_at, now + 3 * refresh);
        assert_eq!(published.problem, None);

        // The second set credits the monotonic time since the first.
        let later = at + Duration::from_secs(60);
        task.settle(
            Some(&set(root.key_set())),
            now,
            later,
            Support::default(),
            &service,
        );
        assert_eq!(task.validated, Some(later));
    }

    /// No set is a failed refresh: the file records the attempt, the tracker keeps its last
    /// success, and the next refresh is a retry interval away.
    #[test]
    fn no_set_is_written_and_waits_one_retry() {
        let dir = tempfile::tempdir().unwrap();
        let root = resolver::testing::Signed::around_now(".");
        let mut task = task(dir.path().join(FILE), trusting(&root));
        let (now, at) = (about_now(), Instant::now());
        task.settle(None, now, at, Support::default(), &DnsService::new());
        let retry = task.tracker.retry_after(now);
        assert_eq!(task.tracker.last_success(), None);
        assert_eq!(task.validated, None);
        assert_eq!(task.due, at + retry);
        assert_eq!(task.report.load().problem, Some(AnchorProblem::NoKeySet));
        let (_, attempts) = parse(toml::from_str(&file(dir.path())).unwrap()).unwrap();
        assert_eq!(
            attempts,
            Attempts {
                last: Some(now),
                next: Some(now + retry)
            }
        );
    }

    /// A key that revokes itself leaves the anchors. The file says so, the new anchors are in
    /// force, the cache is flushed, and the change ends, so a snapshot can run again. A file that
    /// cannot be written still leaves the new anchors in force.
    #[test]
    fn a_revocation_is_written_published_and_flushed() {
        let dir = tempfile::tempdir().unwrap();
        let root = resolver::testing::Signed::around_now(".");
        let paths = [dir.path().join(FILE), dir.path().join("missing").join(FILE)];
        for path in paths {
            let mut task = task(path.clone(), trusting(&root));
            let service = DnsService::new();
            let seen = service.flushes().seen();
            task.settle(
                Some(&set(root.revoked_key_set())),
                about_now(),
                Instant::now(),
                Support::default(),
                &service,
            );
            assert!(task.tracker.is_deleted(), "the last anchor revoked itself");
            assert!(task.tracker.trusted_keys().is_empty());
            assert_eq!(
                in_force(&task),
                Some(task.tracker.anchors().to_bytes()),
                "{}",
                path.display()
            );
            assert!(service.flushes().since(seen));
            let published = task.report.load();
            assert!(published.deleted && published.trusted.is_empty());
            assert!(!published.ok(about_now()));
            assert_eq!(published.states.revoked, 1);
            if path.exists() {
                let text = std::fs::read_to_string(&path).unwrap();
                assert!(text.contains("deleted = true"), "{text}");
                assert!(text.contains("state = \"revoked\""), "{text}");
            }
        }
    }

    /// A set that no trusted key signed is a failed refresh, and the report says why. The last
    /// success stays where it was, so the report turns stale on the same day.
    #[test]
    fn an_unsigned_set_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let root = resolver::testing::Signed::around_now(".");
        let stranger = resolver::testing::Signed::around_now(".");
        let mut task = task(dir.path().join(FILE), trusting(&root));
        let before = task.report.load().stale_at;
        task.settle(
            Some(&set(stranger.key_set())),
            about_now(),
            Instant::now(),
            Support::default(),
            &DnsService::new(),
        );
        let published = task.report.load();
        assert_eq!(published.problem, Some(AnchorProblem::Unsigned));
        assert_eq!(published.stale_at, before);
        assert_eq!(published.trusted, [AnchorKey::of(&root.dnskey).tag()]);
    }

    /// A pending key is reported with the day it becomes trusted: the last success, plus the part
    /// of its hold-down that the credit does not cover. Before any success, its first sight counts.
    #[test]
    fn a_pending_key_is_reported_with_its_day() {
        let [first, _] = <[AnchorKey; 2]>::try_from(built_in()).unwrap();
        let hold_down = Duration::from_secs(30 * DAY);
        let credit = Duration::from_secs(12 * DAY);
        let seen = today() - credit;
        let restore = |last_success| {
            Tracker::restore(
                vec![
                    (first.clone(), KeyState::Valid),
                    (
                        stranger(1),
                        KeyState::AddPend {
                            first_seen: seen,
                            hold_down,
                            credit,
                            introduced_by: vec![first.clone()],
                        },
                    ),
                ],
                false,
                last_success,
                Ttl::new(172_800).unwrap(),
                None,
            )
            .unwrap()
        };
        let pending = |tracker: &Tracker| report(tracker, today(), None, false).pending;
        assert_eq!(
            report(&restore(None), today(), None, false).states,
            AnchorStates {
                pending: 1,
                valid: 1,
                ..AnchorStates::default()
            }
        );
        assert_eq!(
            pending(&restore(Some(today()))),
            [PendingAnchor {
                tag: stranger(1).tag(),
                trusted_from: today() + Duration::from_secs(18 * DAY),
            }]
        );
        assert_eq!(
            pending(&restore(None))[0].trusted_from,
            seen + Duration::from_secs(18 * DAY)
        );
    }

    /// A pending key that passes its hold-down joins the anchors. The new anchors are in force, the
    /// change ends, and nothing is flushed, because the anchors trust more than before.
    #[test]
    fn a_key_past_its_hold_down_is_published_without_a_flush() {
        use dns_proto::{Algorithm, Class, DnskeyFlags, Name, RData, Record};
        let dir = tempfile::tempdir().unwrap();
        let root = resolver::testing::Signed::around_now(".");
        let new = Dnskey::new(
            DnskeyFlags::new(257),
            Dnskey::PROTOCOL,
            Algorithm::ED25519,
            vec![7; 32],
        );
        let hold_down = Duration::from_secs(30 * DAY);
        let tracker = Tracker::restore(
            vec![
                (AnchorKey::of(&root.dnskey), KeyState::Valid),
                (
                    AnchorKey::of(&new),
                    KeyState::AddPend {
                        first_seen: about_now() - hold_down,
                        hold_down,
                        credit: hold_down - Duration::from_secs(60),
                        introduced_by: vec![AnchorKey::of(&root.dnskey)],
                    },
                ),
            ],
            false,
            None,
            Ttl::new(172_800).unwrap(),
            None,
        )
        .unwrap();
        let mut task = task(dir.path().join(FILE), tracker);
        let before = in_force(&task);
        let at = Instant::now();
        task.validated = Some(at);
        let service = DnsService::new();
        let seen = service.flushes().seen();
        let key = |dnskey: &Dnskey<'static>| {
            Record::new(
                Name::root(),
                Class::IN,
                Ttl::new(3_600).unwrap(),
                RData::Dnskey(dnskey.clone()),
            )
        };
        let records = root.sign(vec![key(&root.dnskey), key(&new)]);
        task.settle(
            Some(&set(records)),
            about_now(),
            at + Duration::from_secs(3_600),
            Support::default(),
            &service,
        );
        assert!(task.tracker.anchors().trusts(&new));
        assert_ne!(in_force(&task), before);
        assert_eq!(in_force(&task), Some(task.tracker.anchors().to_bytes()));
        assert!(!service.flushes().since(seen));
    }

    /// An upstream that answers every question with `records`, as the root answers its DNSKEY
    /// question.
    async fn root_upstream(records: Vec<dns_proto::Record<'static>>) -> std::net::SocketAddr {
        let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let local = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            while let Ok((read, from)) = socket.recv_from(&mut buffer).await {
                let Ok(query) = dns_proto::Message::parse(&buffer[..read]) else {
                    continue;
                };
                let mut reply = dns_proto::Message::response_to(&query, 1232).into_owned();
                reply.answers = records.clone();
                let mut out = Vec::new();
                reply.write(&mut out).unwrap();
                let _ = socket.send_to(&out, from).await;
            }
        });
        local
    }

    /// A service that validates with the key of `root`, and forwards to a [`root_upstream`] that
    /// answers with `records`. `DnsService::root_keys` asks only where validation is on.
    async fn root_service(
        root: &resolver::testing::Signed,
        records: Vec<dns_proto::Record<'static>>,
    ) -> DnsService {
        let upstream = root_upstream(records).await;
        let clock = ClockGate::new(UNIX_EPOCH, Instant::now(), Duration::ZERO);
        clock.witness();
        let service = DnsService::new();
        service.reload(
            1,
            pipeline::Settings {
                forwarding: pipeline::Forwarding::to(vec![pipeline::Upstream::udp([upstream])]),
                dnssec: Some(Arc::new(resolver::Validator {
                    anchors: Arc::new(resolver::Anchors::new(root.anchor())),
                    chain: Arc::default(),
                    clock: Arc::new(clock),
                    grace_names: Vec::new(),
                    negative: Arc::default(),
                    support: Support::default(),
                    failure_ttl: Duration::from_secs(60),
                    aggressive: true,
                })),
                ..pipeline::Settings::default()
            },
        );
        service
    }

    /// A published revision of `server.toml` as `text` gives it.
    fn revision(revision: u64, text: &str) -> config::Snapshot {
        let raw: config::raw::Server = toml::from_str(text).unwrap();
        config::Snapshot::new(
            revision,
            config::Node::default(),
            config::Server::validate(raw, Path::new("server.toml")).unwrap(),
            config::Blocking::default(),
            config::clients::Checked::default(),
            std::collections::BTreeMap::new(),
            Arc::default(),
        )
    }

    /// The attempts as the file keeps them, in whole seconds. `refresh` reads the wall clock itself,
    /// so its times hold the part of a second that the file drops.
    fn whole(attempts: Attempts) -> Attempts {
        let whole = |time: Option<SystemTime>| {
            time.map(|time| {
                let seconds = time.duration_since(UNIX_EPOCH).unwrap().as_secs();
                UNIX_EPOCH + Duration::from_secs(seconds)
            })
        };
        Attempts {
            last: whole(attempts.last),
            next: whole(attempts.next),
        }
    }

    /// A fetch that brings no set back is a failed refresh. `refresh` settles it: the file records
    /// the attempt, the report names the problem, and the next try is a retry interval away.
    #[tokio::test]
    async fn a_refresh_with_no_set_waits_one_retry() {
        let dir = tempfile::tempdir().unwrap();
        let root = resolver::testing::Signed::around_now(".");
        let service = root_service(&root, Vec::new()).await;
        assert_eq!(service.root_keys().await, RootKeys::Failed);
        let start = Instant::now();
        let task = task(dir.path().join(FILE), trusting(&root));
        let task = refresh(task, &service, &config::Live::new(revision(1, ""))).await;
        let retry = task.tracker.retry_after(SystemTime::now());
        assert!(task.due >= start + retry && task.due <= Instant::now() + retry);
        assert_eq!(task.validated, None);
        assert_eq!(task.tracker.last_success(), None);
        assert!(task.attempts.last.is_some());
        let (_, attempts) = parse(toml::from_str(&file(dir.path())).unwrap()).unwrap();
        assert_eq!(attempts, whole(task.attempts));
        assert_eq!(task.report.load().problem, Some(AnchorProblem::NoKeySet));
    }

    /// The key set of `root` with the TTL of the real root, two days. Its signature ends in a day,
    /// so a refresh interval is 12 hours and a retry interval is 2.4 hours. With the one hour TTL
    /// of `Signed::key_set`, both are the floor of one hour, and a test cannot tell them apart.
    fn long_key_set(root: &resolver::testing::Signed) -> Vec<dns_proto::Record<'static>> {
        root.sign(vec![dns_proto::Record::new(
            dns_proto::Name::root(),
            dns_proto::Class::IN,
            Ttl::new(172_800).unwrap(),
            dns_proto::RData::Dnskey(root.dnskey.clone()),
        )])
    }

    /// A set that a trusted key signed settles through `refresh`: the tracker records the success,
    /// the file says so, and the next refresh is a refresh interval away.
    #[tokio::test]
    async fn a_refresh_with_a_validated_set_waits_one_refresh() {
        let dir = tempfile::tempdir().unwrap();
        let root = resolver::testing::Signed::around_now(".");
        let service = root_service(&root, long_key_set(&root)).await;
        let start = Instant::now();
        let task = task(dir.path().join(FILE), trusting(&root));
        let task = refresh(task, &service, &config::Live::new(revision(1, ""))).await;
        let now = SystemTime::now();
        let refresh = task.tracker.refresh_after(now);
        assert_ne!(
            refresh,
            task.tracker.retry_after(now),
            "the two intervals differ"
        );
        assert!(task.due >= start + refresh && task.due <= Instant::now() + refresh);
        assert!(task.validated.is_some());
        assert!(task.tracker.last_success().is_some());
        let (read, attempts) = parse(toml::from_str(&file(dir.path())).unwrap()).unwrap();
        assert_eq!(read.keys(), task.tracker.keys());
        assert_eq!(
            read.last_success(),
            whole(task.attempts).last,
            "the success is the attempt"
        );
        assert_eq!(attempts, whole(task.attempts));
        let published = task.report.load();
        assert_eq!(published.problem, None);
        assert_eq!(published.last_success, task.tracker.last_success());
    }

    /// A `settle` that panics leaves the task as it was before the refresh, whatever it changed
    /// first, and the next try is a retry interval away.
    #[tokio::test]
    async fn a_settle_that_panics_keeps_the_task() {
        let dir = tempfile::tempdir().unwrap();
        let root = resolver::testing::Signed::around_now(".");
        let before = task(dir.path().join(FILE), trusting(&root));
        let start = Instant::now();
        let task = blocking(before.clone(), |task| {
            task.tracker = Tracker::seeded(today());
            task.validated = Some(Instant::now());
            task.attempts.last = Some(today());
            panic!("a settle that panics");
        })
        .await;
        assert_eq!(task.tracker, before.tracker);
        assert_eq!(task.validated, None);
        assert_eq!(task.attempts, Attempts::default());
        let retry = task.tracker.retry_after(SystemTime::now());
        assert!(task.due >= start + retry && task.due <= Instant::now() + retry);
        assert!(!dir.path().join(FILE).exists());
    }

    /// Start `watch` on a tracker that trusts `root`, with its file in `dir`. The report it
    /// publishes comes back.
    fn watching(
        dir: &Path,
        root: &resolver::testing::Signed,
        service: DnsService,
        live: &Arc<config::Live>,
        clock: &Arc<ClockGate>,
    ) -> Arc<ArcSwap<AnchorReport>> {
        let opened = Opened {
            tracker: trusting(root),
            attempts: Attempts::default(),
            started: today(),
            damaged: false,
        };
        let report = Arc::new(ArcSwap::from_pointee(first_report(&opened)));
        let anchors = Arc::new(resolver::Anchors::new(opened.tracker.anchors()));
        watch(
            dir,
            opened,
            Arc::clone(&report),
            anchors,
            service,
            Arc::clone(live),
            Arc::clone(clock),
        );
        report
    }

    /// How long a test waits to see that the task did not ask.
    const QUIET: Duration = Duration::from_millis(300);

    /// Wait for the task to publish a report after `before`. It publishes after each fetch,
    /// whatever came back, and after it wrote the file. The bound is far past what the test waits
    /// for, so a slow machine does not fail it.
    async fn published(
        report: &ArcSwap<AnchorReport>,
        before: &Arc<AnchorReport>,
        what: &str,
    ) -> Arc<AnchorReport> {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let now = report.load_full();
            if !Arc::ptr_eq(&now, before) {
                return now;
            }
            assert!(Instant::now() < deadline, "no refresh {what}");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// The loop of `watch` under a clock the gate trusts. It asks nothing while validation is off,
    /// and a revision that turns it on wakes it. After the refresh, a new revision does not make it
    /// ask again before the refresh interval ends.
    #[tokio::test]
    async fn the_task_asks_once_validation_is_on() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE);
        let root = resolver::testing::Signed::around_now(".");
        let service = root_service(&root, long_key_set(&root)).await;
        let live = Arc::new(config::Live::new(revision(
            1,
            "dnssec_validation = false\n",
        )));
        let clock = Arc::new(ClockGate::new(UNIX_EPOCH, Instant::now(), Duration::ZERO));
        assert!(!clock.clock(SystemTime::now(), Instant::now()).grace());
        let report = watching(dir.path(), &root, service, &live, &clock);
        let first = report.load_full();
        tokio::time::sleep(QUIET).await;
        assert!(!path.exists(), "validation is off");

        live.publish(revision(2, "dnssec_validation = true\n"));
        let refreshed = published(&report, &first, "after validation turned on").await;
        assert_eq!(refreshed.problem, None);
        assert!(refreshed.last_success.is_some());
        assert!(path.exists());

        // Each refresh publishes a new report, and a second one in the same second writes the same
        // file, so the report is what tells them apart.
        live.publish(revision(3, "dnssec_validation = true\n"));
        tokio::time::sleep(QUIET).await;
        assert!(
            Arc::ptr_eq(&report.load_full(), &refreshed),
            "the next refresh is 12 hours away"
        );
    }

    /// The loop of `watch` with validation on. It asks nothing while no time client set the clock,
    /// and it reads the gate again each second, so a witness lets it ask.
    #[tokio::test]
    async fn the_task_asks_once_the_clock_is_trusted() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE);
        let root = resolver::testing::Signed::around_now(".");
        let service = root_service(&root, long_key_set(&root)).await;
        let live = Arc::new(config::Live::new(revision(1, "dnssec_validation = true\n")));
        let clock = Arc::new(ClockGate::new(
            UNIX_EPOCH,
            Instant::now(),
            Duration::from_secs(3_600),
        ));
        let report = watching(dir.path(), &root, service, &live, &clock);
        let first = report.load_full();
        tokio::time::sleep(QUIET).await;
        assert!(!path.exists(), "no time client set the clock");

        let witnessed = Instant::now();
        clock.witness();
        let refreshed = published(&report, &first, "after the witness").await;
        assert!(
            witnessed.elapsed() < UNTRUSTED * 3,
            "the task reads the gate each second"
        );
        assert_eq!(refreshed.problem, None);
        assert!(path.exists());
    }

    /// The rollover simulation of the task. A service forwards to an upstream that serves the root
    /// keys K1 and K2, signed by K1. The task fetches and settles once a day, and the server stops
    /// on day 15 of the hold-down of K2. The start reads the file back, and the hold-down goes on
    /// where it stopped: K2 is trusted 15 days later, not 30.
    ///
    /// The days pass on the monotonic clock, which `Task::settle` takes as an argument. The wall
    /// clock moves by minutes, so the signatures of `Signed` hold. `refresh` reads both clocks
    /// itself, so the test runs its two halves: `DnsService::root_keys`, then `Task::settle`.
    ///
    /// The first process starts from `trusting`, not from `open`, so the file holds no built-in
    /// key. The `open` of the restart adds KSK-2017 and KSK-2024, and the fixture set leaves them
    /// Missing. A real first start writes them at once, and they change nothing the hold-down waits
    /// for.
    #[tokio::test]
    async fn a_restart_keeps_the_hold_down() {
        use dns_proto::{Algorithm, Class, DnskeyFlags, Name, RData, Record};
        let dir = tempfile::tempdir().unwrap();
        let root = resolver::testing::Signed::around_now(".");
        let k2 = Dnskey::new(
            DnskeyFlags::new(257),
            Dnskey::PROTOCOL,
            Algorithm::ED25519,
            vec![7; 32],
        );
        let key = |dnskey: &Dnskey<'static>| {
            Record::new(
                Name::root(),
                Class::IN,
                Ttl::new(3_600).unwrap(),
                RData::Dnskey(dnskey.clone()),
            )
        };
        let service = root_service(&root, root.sign(vec![key(&root.dnskey), key(&k2)])).await;
        let seen = service.flushes().seen();
        let pending = |tracker: &Tracker| {
            tracker.keys().iter().find_map(|(tracked, state)| {
                (*tracked == AnchorKey::of(&k2)).then_some(state.clone())
            })
        };
        let wall = about_now();
        let minute = Duration::from_secs(60);
        let day = Duration::from_secs(DAY);

        // One refresh a day, days 0 to 15 of the hold-down, on one monotonic clock.
        let mut running = task(dir.path().join(FILE), trusting(&root));
        let start = Instant::now();
        let mut last = wall;
        for days in 0..16 {
            let RootKeys::Fetched(set) = service.root_keys().await else {
                panic!("the root keys on day {days}")
            };
            last = wall + minute * days;
            running.settle(
                Some(&set),
                last,
                start + day * days,
                Support::default(),
                &service,
            );
        }
        let Some(KeyState::AddPend {
            first_seen, credit, ..
        }) = pending(&running.tracker)
        else {
            panic!("K2 waits out its hold-down")
        };
        assert_eq!(first_seen, wall);
        assert_eq!(credit, day * 15);

        // The restart: a new process, with the file and no monotonic time from before. It was down
        // for ten minutes, and that is what the first set after it credits.
        drop(running);
        let now = last + minute * 10;
        let Opened {
            tracker, attempts, ..
        } = open(dir.path(), now);
        let Some(KeyState::AddPend { credit, .. }) = pending(&tracker) else {
            panic!("K2 still waits after the restart")
        };
        assert_eq!(credit, day * 15, "the file kept the credit");
        assert_eq!(attempts.last, Some(last));
        let mut restarted = task(dir.path().join(FILE), tracker);
        restarted.attempts = attempts;
        let start = Instant::now();
        for days in 0..16 {
            assert!(
                !restarted.tracker.anchors().trusts(&k2),
                "K2 is trusted on day {days} after the restart"
            );
            let RootKeys::Fetched(set) = service.root_keys().await else {
                panic!("the root keys on day {days} after the restart")
            };
            restarted.settle(
                Some(&set),
                now + minute * days,
                start + day * days,
                Support::default(),
                &service,
            );
            if days == 0 {
                let Some(KeyState::AddPend { credit, .. }) = pending(&restarted.tracker) else {
                    panic!("K2 still waits after the first set")
                };
                assert_eq!(
                    credit,
                    day * 15 + minute * 10,
                    "the ten minutes it was down"
                );
            }
        }
        assert_eq!(pending(&restarted.tracker), Some(KeyState::Valid));
        assert_eq!(
            in_force(&restarted),
            Some(restarted.tracker.anchors().to_bytes())
        );
        let (read, _) = parse(toml::from_str(&file(dir.path())).unwrap()).unwrap();
        assert_eq!(read, restarted.tracker, "the file says K2 is trusted");
        assert!(
            !service.flushes().since(seen),
            "trust grew, so nothing was flushed"
        );
    }

    /// A fetch that does not start is not an attempt: no file, no change of the tracker, and the
    /// next try is a retry interval away.
    #[tokio::test]
    async fn a_skipped_fetch_is_not_an_attempt() {
        let dir = tempfile::tempdir().unwrap();
        let tracker = Tracker::seeded(today());
        let task = task(dir.path().join(FILE), tracker.clone());
        let start = Instant::now();
        let live = config::Live::new(revision(1, ""));
        let task = refresh(task, &DnsService::new(), &live).await;
        assert_eq!(task.tracker, tracker);
        assert_eq!(task.attempts, Attempts::default());
        assert!(task.due >= start + Duration::from_secs(3_600));
        assert!(!dir.path().join(FILE).exists());
        let published = task.report.load();
        assert_eq!(published.problem, Some(AnchorProblem::Skipped));
        assert_eq!(published.trusted, tracker.anchors().tags());
    }

    /// A set whose planted signatures spend the crypto budget, beside the real ones of `root`.
    fn spent(root: &resolver::testing::Signed) -> RecordSet {
        let at = u32::try_from(about_now().duration_since(UNIX_EPOCH).unwrap().as_secs()).unwrap();
        let tag = AnchorKey::of(&root.dnskey).tag();
        let mut records: Vec<dns_proto::Record<'static>> = (0u8..20)
            .map(|n| {
                dns_proto::Record::new(
                    dns_proto::Name::root(),
                    dns_proto::Class::IN,
                    Ttl::new(172_800).unwrap(),
                    dns_proto::RData::Rrsig(dns_proto::Rrsig::new(
                        dns_proto::RecordType::DNSKEY,
                        dns_proto::Algorithm::ED25519,
                        0,
                        172_800,
                        at + 86_400,
                        at - 86_400,
                        tag,
                        dns_proto::Name::root(),
                        vec![n; 64],
                    )),
                )
            })
            .collect();
        records.extend(root.key_set());
        set(records)
    }

    /// Each refresh counts once under its outcome: a validated set, no set, an unsigned set, a
    /// spent budget, and a fetch the resolver skipped.
    ///
    /// A plain test rather than `#[tokio::test]`, because the recorder is installed for this
    /// thread and the runtime has to run inside it.
    #[test]
    fn each_refresh_counts_its_outcome() {
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let root = resolver::testing::Signed::around_now(".");
        let stranger = resolver::testing::Signed::around_now(".");
        let service = DnsService::new();
        metrics::with_local_recorder(&recorder, || {
            let mut task = task(dir.path().join(FILE), trusting(&root));
            for (fetched, problem) in [
                (Some(set(root.key_set())), None),
                (None, Some(AnchorProblem::NoKeySet)),
                (Some(set(stranger.key_set())), Some(AnchorProblem::Unsigned)),
                (Some(spent(&root)), Some(AnchorProblem::Budget)),
            ] {
                let support = Support::default();
                task.settle(
                    fetched.as_ref(),
                    about_now(),
                    Instant::now(),
                    support,
                    &service,
                );
                assert_eq!(task.report.load().problem, problem);
            }
            let live = config::Live::new(revision(1, ""));
            let task = runtime.block_on(refresh(task, &service, &live));
            assert_eq!(task.report.load().problem, Some(AnchorProblem::Skipped));
        });
        let text = handle.render();
        for outcome in ["validated", "failed", "unvalidated", "budget", "skipped"] {
            let line = format!("dns_trust_anchor_refreshes_total{{outcome=\"{outcome}\"}} 1\n");
            assert!(text.contains(&line), "{line} in {text}");
        }
    }

    /// The sampler reads the published report at each tick, so the gauge follows each state up
    /// and down, and a state that holds no key reads 0. Each state holds a different count, so a
    /// label on the wrong count fails.
    #[test]
    fn the_key_gauge_follows_the_published_report() {
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let root = resolver::testing::Signed::around_now(".");
        let task = task(dir.path().join(FILE), trusting(&root));
        let tick = Duration::from_millis(10);
        metrics::with_local_recorder(&recorder, || {
            runtime.block_on(async {
                sample(Arc::clone(&task.report), tick);
                let revoked = KeyState::Revoked { absent_since: None };
                let mut keys = vec![
                    (AnchorKey::of(&root.dnskey), revoked.clone()),
                    (
                        stranger(1),
                        KeyState::AddPend {
                            first_seen: today(),
                            hold_down: Duration::from_secs(30 * DAY),
                            credit: Duration::ZERO,
                            introduced_by: vec![stranger(2)],
                        },
                    ),
                ];
                let states = [
                    (2..4, KeyState::Valid),
                    (4..7, KeyState::Missing),
                    (7..10, revoked),
                    (10..15, KeyState::Removed),
                ];
                for (seeds, state) in states {
                    keys.extend(seeds.map(|seed| (stranger(seed), state.clone())));
                }
                let revoked =
                    Tracker::restore(keys, false, None, Ttl::new(172_800).unwrap(), None).unwrap();
                for (tracker, gauges) in [
                    (trusting(&root), [0, 1, 0, 0, 0]),
                    (revoked, [1, 2, 3, 4, 5]),
                    (trusting(&root), [0, 1, 0, 0, 0]),
                ] {
                    task.report
                        .store(Arc::new(report(&tracker, today(), None, false)));
                    tokio::time::sleep(tick * 5).await;
                    let text = handle.render();
                    for (state, count) in ["pending", "valid", "missing", "revoked", "removed"]
                        .into_iter()
                        .zip(gauges)
                    {
                        let line = format!("dns_trust_anchor_keys{{state=\"{state}\"}} {count}\n");
                        assert!(text.contains(&line), "{line} in {text}");
                    }
                }
            });
        });
    }

    /// The file is private to the service account and its group, as the configuration is.
    #[cfg(unix)]
    #[test]
    fn the_file_is_written_with_its_mode() {
        use std::os::unix::fs::PermissionsExt as _;
        let root = tempfile::tempdir().unwrap();
        open(root.path(), today());
        let mode = std::fs::metadata(root.path().join(FILE))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, MODE, "{mode:o}");
    }
}
