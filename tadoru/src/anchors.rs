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
        && let Err(error) = file_io::atomic::write(&path, &write(&tracker, attempts), MODE)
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
            file_io::atomic::write(&self.path, &write(&self.tracker, self.attempts), MODE)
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
        toml::from_str(text).map_err(|error| file_io::toml_line::unread_at(text, &error))?;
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
    file_io::moment::from_datetime(datetime).map_err(|why| format!("{datetime}: {}", why.reason()))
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
    file_io::moment::to_datetime(UNIX_EPOCH + Duration::from_secs(seconds))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
