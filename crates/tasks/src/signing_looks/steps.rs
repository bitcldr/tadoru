//! The queue of the starts of a rollover of a ZSK, and of the steps of each rollover.
//!
//! One of them runs at a time, on a thread of the blocking pool, because it can sign for minutes. It
//! takes the place of no look, and no look waits for it. So what a look sees meanwhile takes time away
//! from a wait at once, and a step that rested on that wait is refused.
//!
//! A new look at a zone takes what waits here for it out of the queue, because its own result comes in
//! that place. A step that is refused or fails leaves the zone with the keys that it has.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use config::{CommandError, NotRolled};
use signer::{KeyFileId, RolloverStage, pace};
use tadoru_core::RolloverWait;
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
        more => pace::of((HOUR * 2_u32.pow((more - 1).min(8))).min(DAY)),
    }
}

/// `stage`, where the step begins, as the log names it.
fn stage_word(stage: RolloverStage) -> &'static str {
    match stage {
        RolloverStage::Idle => "idle",
        RolloverStage::ZskPublished => "zsk_published",
        RolloverStage::ZskReplaced => "zsk_replaced",
        RolloverStage::KskDoubled => "ksk_doubled",
        RolloverStage::CskDoubled => "csk_doubled",
    }
}

/// What waits for its turn.
#[derive(Debug)]
pub(super) enum Work {
    Start(ZoneId, KeyFileId),
    Step(Box<Ready>),
}

impl Work {
    pub(super) fn zone(&self) -> &ZoneId {
        match self {
            Self::Start(zone, _) => zone,
            Self::Step(ready) => &ready.zone.zone,
        }
    }

    pub(super) fn tried(&self) -> Tried {
        match self {
            Self::Start(_, file) => Tried {
                file: *file,
                step: None,
            },
            Self::Step(ready) => Tried {
                file: ready.zone.file.identity(),
                step: Some(ready.zone.step_mark()),
            },
        }
    }

    fn run<S: Store>(&self, store: &S) -> Result<KeyFileId, NotRolled> {
        match self {
            Self::Start(zone, _) => store.start_zsk(zone),
            Self::Step(ready) => store.take_step(&ready.ask()),
        }
    }
}

/// What a try is about. A new goal makes another step of the same key file, so the failures of the step
/// before are not its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Tried {
    pub(super) file: KeyFileId,
    /// The mark of the step, `None` for a start.
    pub(super) step: Option<String>,
}

/// The failures of one zone in a row, of one start or step.
#[derive(Debug)]
struct Failed {
    of: Tried,
    failures: u32,
    next: Instant,
    /// The causes that [`Steps::fails_again`] warned of.
    said: BTreeSet<String>,
}

/// What a try gave for the report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Stepped {
    /// The zone has its next key file.
    Done,
    /// It has the same one, for this reason where a person can look at it.
    Refused(Option<RolloverWait>),
}

/// The one that runs.
struct Running {
    zone: ZoneId,
    of: Tried,
    /// Where the step begins, for the log.
    stage: &'static str,
    run: JoinHandle<Result<KeyFileId, NotRolled>>,
}

/// The queue, with what the task keeps of each zone between two tries.
#[derive(Default)]
pub(super) struct Steps {
    waiting: VecDeque<Work>,
    running: Option<Running>,
    failed: HashMap<ZoneId, Failed>,
    /// What each zone whose ZSK is due waits for, as its last start said, with its key file.
    needs: HashMap<ZoneId, (KeyFileId, RolloverWait)>,
}

impl Steps {
    /// Take what waits for `zone` out of the queue, because a new look at it begins.
    pub(super) fn drop_waiting(&mut self, zone: &ZoneId) {
        self.waiting.retain(|work| work.zone() != zone);
    }

    /// Forget each zone that `is_there` does not name.
    pub(super) fn keep(&mut self, is_there: impl Fn(&ZoneId) -> bool) {
        self.waiting.retain(|work| is_there(work.zone()));
        self.failed.retain(|zone, _| is_there(zone));
        self.needs.retain(|zone, _| is_there(zone));
    }

    /// Why the start or the step `tried` of `zone` does not go on, as its last tries said. The first failure
    /// says nothing, because it can be one look that came in between.
    pub(super) fn why(&self, zone: &ZoneId, tried: &Tried) -> Option<RolloverWait> {
        let needs = self.needs.get(zone).filter(|(of, _)| *of == tried.file);
        let failed = self.failed.get(zone).filter(|failed| failed.of == *tried);
        let fails = failed.is_some_and(|failed| failed.failures > 1);
        needs
            .map(|(_, why)| *why)
            .or(fails.then_some(RolloverWait::Failing))
    }

    /// Put `work` at the end of the queue, unless the last tries of the same step failed and its next
    /// one is later.
    pub(super) fn add(&mut self, work: Work) {
        let (zone, tried) = (work.zone(), work.tried());
        let failed = self.failed.get(zone).filter(|failed| failed.of == tried);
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
        let (zone, of) = (work.zone().clone(), work.tried());
        let stage = match &work {
            Work::Start(..) => "start",
            Work::Step(ready) => stage_word(ready.stage),
        };
        let (store, writes) = (Arc::clone(store), writes.clone());
        let run = tokio::task::spawn_blocking(move || {
            let ran = work.run(&*store);
            drop(writes);
            ran
        });
        self.running = Some(Running {
            zone,
            of,
            stage,
            run,
        });
    }

    /// Wait for the end of the one that runs, keep what it says, and give it for the report with its zone
    /// and what it was about. It never ends where none runs. A caller that drops the future
    /// loses nothing.
    pub(super) async fn ended(&mut self) -> (ZoneId, Tried, Stepped) {
        let ran = match self.running.as_mut() {
            Some(running) => (&mut running.run).await,
            None => std::future::pending().await,
        };
        let Some(running) = self.running.take() else {
            return std::future::pending().await;
        };
        let (zone, of) = (running.zone.clone(), running.of.clone());
        let is_done = matches!(ran, Ok(Ok(_)));
        self.took(running, ran);
        let stepped = match is_done {
            true => Stepped::Done,
            false => Stepped::Refused(self.why(&zone, &of)),
        };
        (zone, of, stepped)
    }

    fn took(&mut self, of: Running, ran: Result<Result<KeyFileId, NotRolled>, JoinError>) {
        let zone = of.zone.as_str();
        let refused = match ran {
            Ok(Ok(_)) => {
                self.failed.remove(&of.zone);
                self.needs.remove(&of.zone);
                tracing::info!(
                    target: TARGET,
                    zone,
                    stage = of.stage,
                    "the server took a step of the rollover of a key of a signed zone"
                );
                return;
            }
            Ok(Err(refused)) => refused,
            Err(error) => {
                tracing::error!(
                    target: TARGET,
                    zone,
                    stage = of.stage,
                    error = &crate::ended(&error) as &(dyn std::error::Error + 'static),
                    "a step of the rollover of a key of a signed zone panicked"
                );
                return self.fails(of.zone, of.of);
            }
        };
        match refused {
            // Nothing is wrong, and nothing was signed. The next look asks again.
            NotRolled::NotFree => {}
            NotRolled::Runs => drop(self.needs.remove(&of.zone)),
            NotRolled::DsNotReady => {
                self.needs
                    .insert(of.zone, (of.of.file, RolloverWait::FirstDs));
            }
            // The failures of before were about a step that nobody needs now, so they are not in a row
            // with a later one.
            NotRolled::NotDue => {
                self.failed.remove(&of.zone);
                self.needs.remove(&of.zone);
            }
            // It is decided, and the renewal task ends it. Where that fails too, the key file is still
            // the same one.
            NotRolled::Keys(CommandError::NotSettled { .. }) => {
                let why = "an earlier change of signed zones did not end, so no other one starts";
                self.fails_again(of.zone, of.of, String::from(why));
            }
            NotRolled::Rsa => {
                let needs = (of.of.file, RolloverWait::NoRsaKey);
                if self.needs.insert(of.zone.clone(), needs) != Some(needs) {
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
                    why = why.as_str(),
                    stage = of.stage,
                    "a step of the rollover of a key needs another look at the servers"
                );
                self.fails_again(of.zone, of.of, why);
            }
            NotRolled::Keys(error) => {
                tracing::warn!(
                    target: TARGET,
                    zone,
                    error = &error as &(dyn std::error::Error + 'static),
                    stage = of.stage,
                    "a step of the rollover of a key of a signed zone failed. The zone keeps its \
                     keys, and a later look tries again"
                );
                self.fails(of.zone, of.of);
            }
        }
    }

    fn fails(&mut self, zone: ZoneId, of: Tried) {
        self.needs.remove(&zone);
        let before = self.failed.remove(&zone);
        let before = before.filter(|failed| failed.of == of);
        let (failures, said) =
            before.map_or_else(Default::default, |failed| (failed.failures, failed.said));
        let failures = failures.saturating_add(1);
        let next = Instant::now() + again_after(failures);
        self.failed.insert(
            zone,
            Failed {
                of,
                failures,
                next,
                said,
            },
        );
    }

    /// A failure that can end with the next try, so the first one gives no warning. From the second one
    /// in a row the report sends a person to the log, which then has each cause once.
    fn fails_again(&mut self, zone: ZoneId, of: Tried, why: String) {
        self.fails(zone.clone(), of);
        let Some(failed) = self.failed.get_mut(&zone) else {
            return;
        };
        if failed.failures > 1 && failed.said.insert(why.clone()) {
            tracing::warn!(
                target: TARGET,
                zone = zone.as_str(),
                why,
                "a step of the rollover of a key of a signed zone failed again. The zone keeps its \
                 keys, and a later look tries again"
            );
        }
    }
}
