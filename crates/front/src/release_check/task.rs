//! The task that owns the update check: its schedule, each check and its connection.
//!
//! [`ReleaseCheck`] starts and stops the task through the handle of the runtime, so a commit can
//! call it outside the runtime. Each run of the task has an epoch of the slot of `api`. The task
//! publishes only under the epoch of now, and each step of its check starts only under it. So a
//! task that a revision stopped can neither publish nor start a request of HTTP, even where it runs
//! on past the abort to the end of its poll. Through a proxy, no new write of a tunnel request
//! reaches the socket after the stop.

use std::num::NonZeroU32;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use api::info::{Epoch, Found, Latest, Outcome, UpdateReason, UpdateSlot};
use tadoru_core::retry::{Checked, Draw};
use tadoru_core::{Newest, Prereleases, Release, UnixSeconds, Version};
use tokio::runtime::Handle;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::{Failure, Feed, Gate, Reason, Way, link};

/// The target of the log events of this module: its path in the crate `tadoru`.
const TARGET: &str = "tadoru::release_check::task";

/// Where a check comes from: the feed, or the script of a test, which does no IO.
pub enum Source {
    Feed(Feed),
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    Script(Arc<super::hooks::Script>),
}

impl Source {
    async fn check(
        &self,
        way: &Way,
        wall: impl Fn() -> SystemTime,
        gate: Gate<'_>,
    ) -> Result<Vec<Release>, Failure> {
        match self {
            Self::Feed(feed) => feed.check(way, wall, gate).await,
            #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
            Self::Script(script) => script.check().await,
        }
    }
}

/// The wall clock, which the task reads only for `checked_at`, `good_at` and the date of a
/// `Retry-After`. No deadline comes from it.
#[derive(Clone)]
pub enum Wall {
    System,
    /// A wall clock that a test sets, in seconds since 1970.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    Set(super::hooks::SetWall),
}

impl Wall {
    fn now(&self) -> SystemTime {
        match self {
            Self::System => SystemTime::now(),
            #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
            Self::Set(seconds) => {
                UNIX_EPOCH
                    + std::time::Duration::from_secs(
                        seconds.load(std::sync::atomic::Ordering::SeqCst),
                    )
            }
        }
    }

    /// The wall clock of now, in seconds since 1970. A clock before 1970 reads as 0.
    fn seconds(&self) -> i64 {
        self.now().duration_since(UNIX_EPOCH).map_or(0, |since| {
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        })
    }
}

/// Where the random part of each wait comes from.
#[derive(Clone, Copy)]
pub enum Draws {
    Random,
    /// The same draw each time, so a test knows each wait.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    Fixed(super::hooks::FixedDraw),
}

impl Draws {
    fn draw(self) -> Draw {
        match self {
            Self::Random => Draw::random(),
            #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
            Self::Fixed(bits) => Draw::from_bits(bits),
        }
    }
}

/// What each run of the task takes with it.
#[derive(Clone)]
pub struct Parts {
    pub source: Arc<Source>,
    pub way: Way,
    pub wall: Wall,
    pub draws: Draws,
    /// The record of each deadline that the task arms, for a test.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub probe: Option<Arc<super::hooks::Probe>>,
    /// A synchronous pause of a test, before the publish.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub pause: Option<Arc<super::hooks::Pause>>,
}

/// Whether the check is on, and its task.
enum Run {
    Off,
    /// On. `None` only where the running version does not read, so no task can compare.
    On(Option<JoinHandle<()>>),
    /// Closed by the stop of the server, for good: no `apply` turns it on again.
    Closed,
}

/// The update check of this node: the task that runs it, started and stopped through the handle of
/// the runtime, and the slot that `GET /api/info` reads.
pub struct ReleaseCheck {
    runtime: Handle,
    parts: Parts,
    /// The running version, read once at the start, or its text where it does not read. A version
    /// that does not read leaves no task to run, and the report says so.
    running: Result<Version, String>,
    slot: Arc<UpdateSlot>,
    /// [`ReleaseCheck::apply`], [`ReleaseCheck::close`] and `Drop` take it. The commit of a revision
    /// runs one `apply` at a time, and the stop of the server calls `close` on its own thread while a
    /// writer can still commit, so the lock orders the two.
    run: Mutex<Run>,
}

impl ReleaseCheck {
    /// The check of the feed of the project on `way`, for a binary of the version `running`, which
    /// the user agent of each request of `feed` names too.
    pub fn new(runtime: Handle, feed: Feed, way: Way, running: &str) -> Self {
        let parts = Parts {
            source: Arc::new(Source::Feed(feed.for_version(running))),
            way,
            wall: Wall::System,
            draws: Draws::Random,
            #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
            probe: None,
            #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
            pause: None,
        };
        Self::with(runtime, parts, running)
    }

    /// The check of `parts`, which a test can name.
    pub fn with(runtime: Handle, parts: Parts, running: &str) -> Self {
        Self {
            runtime,
            parts,
            running: Version::parse(running).map_err(|_| String::from(running)),
            slot: Arc::new(UpdateSlot::new()),
            run: Mutex::new(Run::Off),
        }
    }

    /// The routes and the password that each page reads.
    #[cfg(test)]
    pub(crate) fn way(&self) -> &Way {
        &self.parts.way
    }

    /// The slot of the report, for `GET /api/info`.
    pub fn slot(&self) -> Arc<UpdateSlot> {
        Arc::clone(&self.slot)
    }

    /// Turn the check off (`None`), or on with the choice of `update_prereleases`.
    ///
    /// Synchronous and quick: it spawns or aborts through the handle, moves the epoch and writes
    /// the slot, and returns. No IO, no wait for the task and no join, and it never fails. It can
    /// wait for the mutex of the slot while a holder ends its step, and nobody holds it across a
    /// wait for IO. Once it returns with `None`, nothing of the old task is published, and no
    /// lookup, connection, handshake or request of HTTP of it starts. Through a proxy, no new
    /// write of a tunnel request reaches the socket after it returns, and bytes of the tunnel
    /// request that the system already took can still reach the proxy.
    ///
    /// - Off to on: a new epoch, `waiting`, and a new task.
    /// - On to off: the epoch moves, the report goes, and the task is aborted.
    /// - On to on: a new choice, picked again from the last good check, with no request. Where the
    ///   task already ended when this looks, which only a panic does, a new epoch and a new task,
    ///   and the report stays.
    pub fn apply(&self, check: Option<Prereleases>) {
        let mut run = self.lock();
        *run = match (check, std::mem::replace(&mut *run, Run::Off)) {
            (_, Run::Closed) => Run::Closed,
            (None, Run::Off) => Run::Off,
            (None, Run::On(task)) => {
                self.slot.stop();
                if let Some(task) = task {
                    task.abort();
                }
                Run::Off
            }
            (Some(choice), Run::On(Some(task))) if task.is_finished() => {
                let epoch = self.slot.restart(choice);
                Run::On(self.spawn(epoch))
            }
            (Some(choice), Run::On(task)) => {
                self.slot.prefer(choice);
                Run::On(task)
            }
            (Some(choice), Run::Off) => {
                let epoch = self.slot.start(choice);
                Run::On(self.spawn(epoch))
            }
        };
    }

    /// Close the check for the stop of the server: as `apply(None)`, and no later `apply` turns it
    /// on again. So a revision that a writer commits while the stop waits for it starts no check.
    /// A lookup of the name that already runs on the blocking pool can finish
    /// there, and nothing reads its answer.
    pub fn close(&self) {
        // One hold of the lock, so no `apply` of another thread comes between the stop and the
        // latch.
        let mut run = self.lock();
        if let Run::On(task) = std::mem::replace(&mut *run, Run::Closed) {
            self.slot.stop();
            if let Some(task) = task {
                task.abort();
            }
        }
    }

    /// The task of `epoch`. With no running version, none: the report says why.
    fn spawn(&self, epoch: Epoch) -> Option<JoinHandle<()>> {
        let running = match &self.running {
            Ok(running) => running.clone(),
            Err(text) => {
                tracing::warn!(
                    target: TARGET,
                    version = text.as_str(),
                    "the update check does not run: the version of this server does not read as a \
                 version"
                );
                let outcome = Outcome::Failed {
                    at: UnixSeconds::new(self.parts.wall.seconds()),
                    reason: UpdateReason::Version,
                };
                let _ = self.slot.publish(epoch, outcome);
                return None;
            }
        };
        let task = Task {
            parts: self.parts.clone(),
            slot: Arc::clone(&self.slot),
            epoch,
            running,
        };
        Some(self.runtime.spawn(task.run()))
    }

    fn lock(&self) -> MutexGuard<'_, Run> {
        self.run.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether the task of now has ended, for a test that waits for it.
    #[cfg(test)]
    pub(crate) fn ended(&self) -> bool {
        matches!(&*self.lock(), Run::On(Some(task)) if task.is_finished())
    }

    /// Whether the check is on, for a test of the order of a commit.
    #[cfg(any(test, feature = "test-support"))]
    pub fn on(&self) -> bool {
        matches!(&*self.lock(), Run::On(_))
    }

    /// The routes that the next page of the check reads, for a test of the wiring of the start.
    #[cfg(any(test, feature = "test-support"))]
    pub fn routes(&self) -> Arc<tadoru_core::Routes> {
        self.parts.way.routes()
    }

    /// The feed that the check asks, for a test of the wiring of the start: `None` for a script.
    #[cfg(any(test, feature = "test-support"))]
    pub fn feed(&self) -> Option<&Feed> {
        match &*self.parts.source {
            Source::Feed(feed) => Some(feed),
            #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
            Source::Script(_) => None,
        }
    }

    /// The running version that the check compares with, for a test of the wiring of the start.
    #[cfg(any(test, feature = "test-support"))]
    pub fn running(&self) -> Option<&Version> {
        self.running.as_ref().ok()
    }
}

/// The epoch moves before the abort, so a task that runs on to its publish is refused.
impl Drop for ReleaseCheck {
    fn drop(&mut self) {
        self.slot.stop();
        if let Run::On(Some(task)) = std::mem::replace(&mut *self.lock(), Run::Off) {
            task.abort();
        }
    }
}

/// One run of the task, under one epoch.
struct Task {
    parts: Parts,
    slot: Arc<UpdateSlot>,
    epoch: Epoch,
    running: Version,
}

impl Task {
    /// Wait, check, publish, and again, until the epoch moves.
    async fn run(self) {
        let mut checked = Checked::Never;
        // The reason of the failure that the log named last, so a failure of the same kind in a
        // row says nothing more.
        let mut warned: Option<&'static str> = None;
        // The newer version that the log named last, named again only after another one.
        let mut named: Option<Version> = None;
        loop {
            let now = Instant::now();
            // The wait is at most 30 hours, which an `Instant` always holds.
            let Some(at) = now.checked_add(checked.next_wait(self.parts.draws.draw())) else {
                return;
            };
            #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
            if let Some(probe) = &self.parts.probe {
                probe.armed(at);
            }
            tokio::time::sleep_until(at).await;
            let gate = Gate::Task {
                slot: &self.slot,
                epoch: self.epoch,
            };
            let wall = || self.parts.wall.now();
            let result = self.parts.source.check(&self.parts.way, wall, gate).await;
            let at = UnixSeconds::new(self.parts.wall.seconds());
            let outcome = match &result {
                Ok(releases) => {
                    checked = Checked::Good;
                    Outcome::Good(self.found(at, releases))
                }
                Err(failure) => {
                    let Some(reason) = shown(failure.reason()) else {
                        return;
                    };
                    checked = failed(checked, failure.reason());
                    Outcome::Failed { at, reason }
                }
            };
            #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
            if let Some(pause) = &self.parts.pause {
                pause.here(super::hooks::Point::Publish);
            }
            let Ok(latest) = self.slot.publish(self.epoch, outcome) else {
                return;
            };
            match result {
                Ok(_) => {
                    warned = None;
                    if let Some(latest) = latest.filter(Latest::newer)
                        && named.as_ref() != Some(latest.version())
                    {
                        tracing::info!(
                            target: TARGET,
                            version = %latest.version(),
                            url = %link(latest.version()),
                            "a newer release of Tadoru is out"
                        );
                        named = Some(latest.version().clone());
                    }
                }
                Err(failure) => {
                    let kind = failure.reason().name();
                    if warned != Some(kind) {
                        tracing::warn!(
                            target: TARGET,
                            reason = kind,
                            message = failure.message(),
                            "the update check failed"
                        );
                        warned = Some(kind);
                    }
                }
            }
        }
    }

    /// What a good check of `releases` found, for each choice of `update_prereleases`.
    fn found(&self, at: UnixSeconds, releases: &[Release]) -> Found {
        let pick = |prereleases| {
            Newest::of(releases, &self.running, prereleases)
                .map(|newest| Latest::new(&newest, link(newest.version())))
        };
        Found::new(at, pick(Prereleases::Skip), pick(Prereleases::Count))
    }
}

/// The reason that the report shows, and none for a check that the gate stopped.
fn shown(reason: Reason) -> Option<UpdateReason> {
    Some(match reason {
        Reason::Connect => UpdateReason::Connect,
        Reason::Proxy => UpdateReason::Proxy,
        Reason::Tls => UpdateReason::Tls,
        Reason::Timeout => UpdateReason::Timeout,
        Reason::Unavailable => UpdateReason::Unavailable,
        Reason::Limit { .. } => UpdateReason::Limit,
        Reason::Status => UpdateReason::Status,
        Reason::Body => UpdateReason::Body,
        Reason::Stopped => return None,
    })
}

/// The schedule after a failure of `reason`, which follows `before`.
fn failed(before: Checked, reason: Reason) -> Checked {
    let in_a_row = match before {
        Checked::Failed { in_a_row, .. } => in_a_row.saturating_add(1),
        Checked::Never | Checked::Good => NonZeroU32::MIN,
    };
    let named = match reason {
        Reason::Limit { named } => named,
        _ => None,
    };
    Checked::Failed { in_a_row, named }
}
