//! The check of a list for an upload (`11-console-parity/02-allow-and-block-lists.md`, "The check
//! of the list").
//!
//! It reads the body with the reading of the source as the new revision names it, and judges it
//! with the gates and the limits of that source, in the order of the pass
//! (`blocklist_sources::refresh`, `pass_over` and `read_and_publish`). The set it compares the list
//! with is the one the pass compares it with: the set that serves under the key of the new revision,
//! or else the set on disk where it was compiled under the same inputs. The read of that set is
//! bounded by bytes and not by time. It is advisory: the pass judges the file again after the
//! revision.
//!
//! The work runs on a blocking thread by the deadline of the request. The thread holds the
//! [`Charge`] of the body until it ends, so the place of the large bodies stays taken while it
//! runs, also after the caller gave up. A caller that gives up sets a flag. The thread reads the
//! flag and the clock between its steps, so a check that nobody waits for stops at the next step.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::http::StatusCode;
use blocklist::gate::{self, Limits, Refusal};
use blocklist::{
    Action, BlocklistError, Checksum, Compiled, Compiler, Counts, Exceptions, Reading, Rules,
    SourceId, SourceKey, Sources, UnreadCounts,
};

use crate::guard::Charge;
use crate::problem::Problem;

/// Whether the check compares the list with the set that serves the source now.
#[derive(Debug, Clone)]
pub enum Continuity {
    /// Compare it with the set that the pass compares it with. That is the set of `held` under the
    /// key of the new revision: the id of the source and its `inputs()` after the change of its
    /// action (review AB-A-005). Where `held` has none, it is the set on disk under `state_root`,
    /// where that set was compiled under the same inputs. The check keeps that one set and drops
    /// `held` before it waits, so a pass that replaces other sets meanwhile frees theirs.
    Against {
        held: Arc<Sources>,
        state_root: PathBuf,
    },
    /// Do not compare it. Every other gate still applies.
    Skipped,
}

/// What the check made of a body that every gate let through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    /// What the reader made of the body.
    pub counts: Counts,
    /// The blake3 checksum of the body, the form of `last_attempt.refused`.
    pub checksum: Checksum,
}

/// What the reader counted in a refused body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Counted {
    /// Lines in the body.
    pub lines: u32,
    /// What was meant to be a rule.
    pub candidates: u32,
    /// Comments, blank lines, real hosts mappings, and the machine's own names.
    pub ignored: u32,
    /// Lines this build does not read.
    pub unsupported: u32,
    /// Lines that look like a rule and are not a usable name.
    pub invalid: u32,
    /// Which shapes the unsupported lines were.
    pub unread: UnreadCounts,
    /// The numbers that the sort makes. `None` where a gate refused the body before the sort, so
    /// they are not known.
    pub sorted: Option<Sorted>,
}

/// The numbers of a body that the sort makes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sorted {
    /// Unique rules.
    pub rules: u32,
    /// Lines whose rule was already there.
    pub duplicates: u32,
    /// Rules that a `$badfilter` line took out.
    pub cancelled: u32,
    /// Cancellations that matched no rule.
    pub cancels_unmatched: u32,
}

impl Counted {
    /// The counts of a body that the sort did not reach.
    fn unsorted(counts: &Counts) -> Self {
        Self {
            lines: counts.lines,
            candidates: counts.candidates,
            ignored: counts.ignored,
            unsupported: counts.unsupported,
            invalid: counts.invalid,
            unread: counts.unread,
            sorted: None,
        }
    }

    /// The counts of a body that the sort reached.
    fn sorted(counts: &Counts) -> Self {
        Self {
            sorted: Some(Sorted {
                rules: counts.rules,
                duplicates: counts.duplicates,
                cancelled: counts.cancelled,
                cancels_unmatched: counts.cancels_unmatched,
            }),
            ..Self::unsorted(counts)
        }
    }
}

/// A body that a gate refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    /// The gate and its numbers, as the record of a pass carries them.
    pub why: Refusal,
    /// What the check read before the gate refused. `None` for a body past the bytes of its
    /// source, which is refused before the read, as the pass refuses it. The pass records no counts
    /// of a refused body, so these are the check's own.
    pub counts: Option<Counted>,
    /// The blake3 checksum of the body. `None` for a body past the bytes of its source, for which
    /// the pass records none either.
    pub checksum: Option<Checksum>,
}

/// The judgment of the check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Every gate lets the body through.
    Fit(Checked),
    /// A gate refuses it.
    Unfit(Refused),
}

/// Check `text` as the list file of `source`, which is the source as the new revision names it,
/// with `limits`, its `limits_for` in that revision, by `deadline`.
///
/// The error is an answer where the check did not judge: `503 out-of-time` past the deadline,
/// `503 unavailable` where the server stops, and `500 internal` for a defect of this build. The
/// blocking thread holds `charge` and the text until it ends, whatever the caller does.
pub async fn check(
    source: &config::blocking::Source,
    limits: Limits,
    continuity: Continuity,
    text: Arc<String>,
    charge: Option<Arc<Charge>>,
    deadline: tokio::time::Instant,
) -> Result<Verdict, Problem> {
    if tokio::time::Instant::now() >= deadline {
        return Err(crate::routes::out_of_time());
    }
    let key = SourceKey::new(source.id().clone(), source.inputs());
    // Read once, under the key that the new revision names, as the pass reads it. The snapshot
    // drops here, before the wait.
    let baseline = match continuity {
        Continuity::Against { held, state_root } => match held.get(&key) {
            Some(serving) => Baseline::Serving(Arc::clone(serving)),
            None => Baseline::Stored(state_root),
        },
        Continuity::Skipped => Baseline::None,
    };
    let made = Made {
        id: source.id().clone(),
        reading: source.reading(),
        action: source.action(),
        scope: source.scope(),
        inputs: source.inputs(),
    };
    let abandoned = Arc::new(AtomicBool::new(false));
    // Set on every way out of this function, an answer included, so a thread that the pool starts
    // late does no work for nobody.
    let _leaving = Leaving(Arc::clone(&abandoned));
    #[cfg(test)]
    hooks::spawned(made.id.as_str());
    let judging = tokio::task::spawn_blocking(move || {
        #[cfg(test)]
        let mut hold = hooks::take(made.id.as_str());
        #[cfg(test)]
        if hooks::panics(made.id.as_str()) {
            panic!("a test asked the check of this list to panic");
        }
        let reached = |_step: Step| {
            #[cfg(test)]
            hooks::reach(&mut hold, _step);
        };
        let left = || abandoned.load(Ordering::Acquire) || tokio::time::Instant::now() >= deadline;
        let judged = judged(&made, &limits, baseline, text.as_bytes(), left, reached);
        drop(text);
        drop(charge);
        #[cfg(test)]
        hooks::exit(hold.as_ref());
        judged
    });
    match tokio::time::timeout_at(deadline, judging).await {
        Err(_) => Err(crate::routes::out_of_time()),
        Ok(joined) => answered(joined, deadline),
    }
}

/// The answer of the blocking thread. A verdict that arrives at or past the deadline is the
/// `out-of-time` of a check that did not finish in time, as a verdict that arrives later is.
fn answered(
    joined: Result<Option<Result<Verdict, BlocklistError>>, tokio::task::JoinError>,
    deadline: tokio::time::Instant,
) -> Result<Verdict, Problem> {
    match joined {
        Ok(Some(Ok(_))) | Ok(None) if tokio::time::Instant::now() >= deadline => {
            Err(crate::routes::out_of_time())
        }
        Ok(None) => Err(crate::routes::out_of_time()),
        Ok(Some(Ok(verdict))) => Ok(verdict),
        Ok(Some(Err(error))) => Err(internal(format!(
            "this build could not compile the list: {error}"
        ))),
        Err(error) if error.is_cancelled() => Err(Problem::unavailable(
            "the server is stopping, and the check of the list did not finish",
        )),
        // The task id and the word alone: the payload of a panic can carry any text, a secret
        // included, and the detail of a `500` reaches the log (decision 469).
        Err(error) => Err(internal(format!(
            "this build could not read the list: task {} panicked",
            error.id()
        ))),
    }
}

/// What the check needs of the source, taken before the blocking thread.
#[derive(Debug)]
struct Made {
    id: SourceId,
    reading: Reading,
    action: Action,
    scope: Exceptions,
    inputs: Checksum,
}

/// The set the continuity gate compares the list with, as the async part found it.
#[derive(Debug)]
enum Baseline {
    /// The set that serves under the key of the new revision.
    Serving(Arc<Compiled>),
    /// No set serves under that key, so the set on disk under this state root, where it was
    /// compiled under the same inputs, as the pass falls back to it.
    Stored(PathBuf),
    /// The continuity gate is skipped.
    None,
}

/// A step of the blocking thread, which a test can wait at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Step {
    /// The thread started.
    Entered,
    /// The body is read, and the cheap gates and the sort are next.
    Read,
    /// The sets are sorted, and the set to compare with is next.
    Sorted,
    /// The set to compare with is found, read from disk where nothing serves, and the gates of
    /// the compiled set are next.
    Baseline,
    /// The gates of the compiled set judged the body, and the last read of the flag and the clock
    /// is next.
    Judged,
    /// The thread has its verdict, after its last read of the flag and the clock.
    Done,
}

/// Sets its flag when it drops: the caller of the check is gone or has its answer.
struct Leaving(Arc<AtomicBool>);

impl Drop for Leaving {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

/// The work of the blocking thread, in the order of the pass: the size, the checksum, the header,
/// the read, the cheap gates, the sort and the gates of the compiled set. `None` where `left` says,
/// at a step, that nobody waits for the answer: the caller gave up, or the deadline passed.
fn judged(
    made: &Made,
    limits: &Limits,
    baseline: Baseline,
    body: &[u8],
    left: impl Fn() -> bool,
    mut reached: impl FnMut(Step),
) -> Option<Result<Verdict, BlocklistError>> {
    reached(Step::Entered);
    if left() {
        return None;
    }
    // A file past the bytes of its source is refused before the read, with no checksum, as the
    // pass refuses a list file (review LA-C-002).
    let size = u64::try_from(body.len()).unwrap_or(u64::MAX);
    if size > limits.bytes {
        return Some(Ok(Verdict::Unfit(Refused {
            why: Refusal::TooLarge {
                bytes: size,
                limit: limits.bytes,
            },
            counts: None,
            checksum: None,
        })));
    }
    let checksum = Checksum::new(*blake3::hash(body).as_bytes());
    let declared = blocklist::header::read(body).declared;
    if left() {
        return None;
    }
    let mut compiler = Compiler::new(made.reading);
    if let Err(error) = compiler.read_body(body) {
        return Some(Err(error));
    }
    reached(Step::Read);
    let unfit = |why, counts| {
        Some(Ok(Verdict::Unfit(Refused {
            why,
            counts: Some(counts),
            checksum: Some(checksum),
        })))
    };
    // The cheap gates, on the counts, before the sort.
    if let Err(why) = gate::readable(&compiler.counts(), size, limits) {
        return unfit(why, Counted::unsorted(&compiler.counts()));
    }
    if left() {
        return None;
    }
    let (rules, counts) = compiler.finish();
    reached(Step::Sorted);
    if left() {
        return None;
    }
    // The set on disk is read only where nothing serves and a gate needs it, as the pass reads it
    // (`pass_over`): compiled under the inputs of the new revision, or no baseline.
    let stored;
    let current: Option<&Rules> = match &baseline {
        Baseline::Serving(serving) => Some(&serving.rules),
        Baseline::Stored(state_root) => {
            stored = blocklist_sources::stored(state_root, &made.id)
                .filter(|artifact| artifact.inputs == made.inputs);
            stored.as_ref().map(|artifact| &artifact.rules)
        }
        Baseline::None => None,
    };
    // The read of the set on disk is bounded by bytes (`blocklist::artifact::MAX_BYTES` for the
    // set, the bytes of the source for its body), not by time, so the clock is read again after it
    // (review UC-16-005).
    reached(Step::Baseline);
    if left() {
        return None;
    }
    let compiled = Compiled {
        id: made.id.clone(),
        rules,
        scope: made.scope,
        counts,
        inputs: made.inputs,
    };
    let verdict = match gate::admissible(
        &counts,
        &compiled,
        made.action,
        current,
        declared,
        size,
        limits,
    ) {
        Ok(()) => Verdict::Fit(Checked { counts, checksum }),
        Err(why) => Verdict::Unfit(Refused {
            why,
            counts: Some(Counted::sorted(&counts)),
            checksum: Some(checksum),
        }),
    };
    reached(Step::Judged);
    if left() {
        return None;
    }
    reached(Step::Done);
    Some(Ok(verdict))
}

/// A `500` of a defect of this build, with nothing submitted.
fn internal(detail: String) -> Problem {
    Problem::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "internal",
        "The list could not be checked",
        detail,
    )
}

/// The places where a test holds the blocking thread, and what it saw, by source id.
#[cfg(test)]
pub(crate) mod hooks {
    use std::sync::Mutex;
    use std::sync::mpsc::{Receiver, Sender};

    use super::Step;

    /// Where a test holds the thread of one source, and where it hears of each step.
    pub(crate) struct Hold {
        /// The step to wait at, where the test waits at one.
        pub(crate) at: Option<Step>,
        /// Each step reached, then `None` once the thread dropped what it held.
        pub(crate) seen: Sender<Option<Step>>,
        /// What the thread waits for at `at`.
        pub(crate) release: Receiver<()>,
    }

    static HOLDS: Mutex<Vec<(String, Hold)>> = Mutex::new(Vec::new());
    static SPAWNED: Mutex<Vec<String>> = Mutex::new(Vec::new());
    static PANICS: Mutex<Vec<String>> = Mutex::new(Vec::new());

    /// Hear each step of the thread of source `id`, and hold it at `at`, where it is a step. The
    /// sender lets it go.
    pub(crate) fn hold(id: &str, at: Option<Step>) -> (Receiver<Option<Step>>, Sender<()>) {
        let (seen, heard) = std::sync::mpsc::channel();
        let (release, waits) = std::sync::mpsc::channel();
        if let Ok(mut holds) = HOLDS.lock() {
            holds.push((
                String::from(id),
                Hold {
                    at,
                    seen,
                    release: waits,
                },
            ));
        }
        (heard, release)
    }

    /// Make the thread of source `id` panic as it starts.
    pub(crate) fn panic_at(id: &str) {
        if let Ok(mut panics) = PANICS.lock() {
            panics.push(String::from(id));
        }
    }

    /// Whether a thread was spawned for source `id`.
    pub(crate) fn was_spawned(id: &str) -> bool {
        SPAWNED
            .lock()
            .map(|spawned| spawned.iter().any(|seen| seen == id))
            .unwrap_or(false)
    }

    pub(super) fn spawned(id: &str) {
        if let Ok(mut spawned) = SPAWNED.lock() {
            spawned.push(String::from(id));
        }
    }

    pub(super) fn panics(id: &str) -> bool {
        PANICS
            .lock()
            .map(|panics| panics.iter().any(|named| named == id))
            .unwrap_or(false)
    }

    pub(super) fn take(id: &str) -> Option<Hold> {
        let mut holds = HOLDS.lock().ok()?;
        let at = holds.iter().position(|(held, _)| held == id)?;
        Some(holds.remove(at).1)
    }

    pub(super) fn reach(hold: &mut Option<Hold>, step: Step) {
        if let Some(hold) = hold {
            let _ = hold.seen.send(Some(step));
            if hold.at == Some(step) {
                let _ = hold.release.recv();
            }
        }
    }

    pub(super) fn exit(hold: Option<&Hold>) {
        if let Some(hold) = hold {
            let _ = hold.seen.send(None);
        }
    }
}

#[cfg(test)]
#[path = "check_tests.rs"]
mod tests;
