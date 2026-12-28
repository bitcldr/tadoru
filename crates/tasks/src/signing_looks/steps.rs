//! The queue of the starts and the steps of the rollovers of the ZSK.
//!
//! One of them runs at a time, on a thread of the blocking pool, because it can sign for minutes. It
//! takes the place of no look, and no look waits for it. So what a look sees meanwhile takes time away
//! from a wait at once, and a step that rested on that wait is refused.
//!
//! A new look at a zone takes what waits here for it out of the queue, because its own result comes in
//! that place. A step that is refused or fails leaves the zone with the keys that it has.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use config::{CommandError, NotRolled};
use signer::KeyFileId;
use tokio::sync::mpsc;
use tokio::task::{JoinError, JoinHandle};
use tokio::time::Instant;
use zone::ZoneId;

use super::rollover::Ready;
use super::{DAY, HOUR, Store};

/// The target of the log events of this module: its path in the crate `tadoru`.
const TARGET: &str = "tadoru::signing_looks::steps";

/// How long the step that failed `failures` times in a row waits for its next try. The first failure
/// can be one look that came in between, so the next look tries again.
fn again_after(failures: u32) -> Duration {
    match failures {
        0 | 1 => Duration::ZERO,
        more => (HOUR * 2_u32.pow((more - 1).min(8))).min(DAY),
    }
}

/// What waits for its turn.
#[derive(Debug)]
pub(super) enum Work {
    Start(ZoneId, KeyFileId),
    Step(Box<Ready>),
}

impl Work {
    fn of(&self) -> (&ZoneId, KeyFileId) {
        match self {
            Self::Start(zone, file) => (zone, *file),
            Self::Step(ready) => (&ready.zone.zone, ready.zone.file.identity()),
        }
    }

    fn run<S: Store>(&self, store: &S) -> Result<KeyFileId, NotRolled> {
        match self {
            Self::Start(zone, _) => store.start_zsk(zone),
            Self::Step(ready) => store.take_step(&ready.ask()),
        }
    }
}

/// The failures of one zone in a row, with one key file.
#[derive(Debug, Clone, Copy)]
struct Failed {
    file: KeyFileId,
    failures: u32,
    next: Instant,
}

/// The one that runs.
struct Running {
    zone: ZoneId,
    file: KeyFileId,
    is_start: bool,
    run: JoinHandle<Result<KeyFileId, NotRolled>>,
}

/// The queue, with what the task keeps of each zone between two tries.
#[derive(Default)]
pub(super) struct Steps {
    waiting: VecDeque<Work>,
    running: Option<Running>,
    failed: HashMap<ZoneId, Failed>,
    /// The key file of each zone whose missing RSA key is in the log.
    needs_rsa: HashMap<ZoneId, KeyFileId>,
}

impl Steps {
    /// Take what waits for `zone` out of the queue, because a new look at it begins.
    pub(super) fn drop_waiting(&mut self, zone: &ZoneId) {
        self.waiting.retain(|work| work.of().0 != zone);
    }

    /// Forget each zone that `is_there` does not name.
    pub(super) fn keep(&mut self, is_there: impl Fn(&ZoneId) -> bool) {
        self.waiting.retain(|work| is_there(work.of().0));
        self.failed.retain(|zone, _| is_there(zone));
        self.needs_rsa.retain(|zone, _| is_there(zone));
    }

    /// Put `work` at the end of the queue, unless the last tries of the same step failed and its next
    /// one is later.
    pub(super) fn add(&mut self, work: Work) {
        let (zone, file) = work.of();
        let failed = self.failed.get(zone).filter(|failed| failed.file == file);
        if failed.is_some_and(|failed| Instant::now() < failed.next) {
            return;
        }
        self.drop_waiting(&zone.clone());
        self.waiting.push_back(work);
    }

    /// Begin the next one, where none runs. `writes` is held until it ends, so the stop of the task
    /// waits for it.
    pub(super) fn begin<S: Store>(&mut self, store: &Arc<S>, writes: &mpsc::Sender<()>) {
        if self.running.is_some() {
            return;
        }
        let Some(work) = self.waiting.pop_front() else {
            return;
        };
        let (zone, file) = work.of();
        let (zone, is_start) = (zone.clone(), matches!(work, Work::Start(..)));
        let (store, writes) = (Arc::clone(store), writes.clone());
        let run = tokio::task::spawn_blocking(move || {
            let ran = work.run(&*store);
            drop(writes);
            ran
        });
        self.running = Some(Running {
            zone,
            file,
            is_start,
            run,
        });
    }

    /// Wait for the end of the one that runs, and keep what it says. It never ends where none runs. A
    /// caller that drops the future loses nothing.
    pub(super) async fn ended(&mut self) {
        let Some(running) = self.running.as_mut() else {
            return std::future::pending().await;
        };
        let ran = (&mut running.run).await;
        if let Some(running) = self.running.take() {
            self.took(running, ran);
        }
    }

    fn took(&mut self, of: Running, ran: Result<Result<KeyFileId, NotRolled>, JoinError>) {
        let zone = of.zone.as_str();
        let refused = match ran {
            Ok(Ok(_)) => {
                self.failed.remove(&of.zone);
                self.needs_rsa.remove(&of.zone);
                tracing::info!(
                    target: TARGET,
                    zone,
                    is_start = of.is_start,
                    "the server took a step of the rollover of the ZSK of a signed zone"
                );
                return;
            }
            Ok(Err(refused)) => refused,
            Err(error) => {
                tracing::error!(
                    target: TARGET,
                    zone,
                    error = &crate::ended(&error) as &(dyn std::error::Error + 'static),
                    "a step of the rollover of the ZSK of a signed zone panicked"
                );
                return self.fails(of.zone, of.file);
            }
        };
        match refused {
            // Nothing is wrong, and nothing was signed. The next look asks again.
            NotRolled::NotFree | NotRolled::Runs | NotRolled::DsNotReady => {}
            // The failures of before were about a step that nobody needs now, so they are not in a row
            // with a later one.
            NotRolled::NotDue => drop(self.failed.remove(&of.zone)),
            // It is decided, and the renewal task ends it. Where that fails too, the key file is still
            // the same one.
            NotRolled::Keys(CommandError::NotSettled { .. }) => self.fails(of.zone, of.file),
            NotRolled::Rsa => {
                if self.needs_rsa.insert(of.zone.clone(), of.file) != Some(of.file) {
                    tracing::warn!(
                        target: TARGET,
                        zone,
                        "the ZSK of a signed zone is due, and this server makes no RSA key. The zone \
                         keeps its ZSK until a person imports the next one"
                    );
                }
            }
            NotRolled::LookAgain(why) => {
                tracing::debug!(
                    target: TARGET,
                    zone,
                    why,
                    "a step of the rollover of a ZSK needs another look at the servers"
                );
                self.fails(of.zone, of.file);
            }
            NotRolled::Keys(error) => {
                tracing::warn!(
                    target: TARGET,
                    zone,
                    error = &error as &(dyn std::error::Error + 'static),
                    "a step of the rollover of the ZSK of a signed zone failed. The zone keeps its \
                     keys, and a later look tries again"
                );
                self.fails(of.zone, of.file);
            }
        }
    }

    fn fails(&mut self, zone: ZoneId, file: KeyFileId) {
        let before = self.failed.get(&zone).filter(|failed| failed.file == file);
        let failures = before.map_or(0, |failed| failed.failures).saturating_add(1);
        let next = Instant::now() + again_after(failures);
        self.failed.insert(
            zone,
            Failed {
                file,
                failures,
                next,
            },
        );
    }
}
