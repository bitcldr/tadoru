//! The rows of the acts that a route runs and that are no command, such as a flush of the cache.
//!
//! A route writes the row with [`begin`] right before the act, and an act with no row does not run,
//! but for the switch of blocking. The words of a row come from [`What`] and from fixed codes, never
//! from the text of a request or of an answer. So no secret, no name of a query and no value of a
//! redaction can reach a row.
//!
//! A worker can end after its request gave up. So [`Begun::relay`] stands between the two: it waits
//! for the worker with no limit, hands the answer on, and writes the end. The answer never waits for
//! the end: a slow disk must not turn a result that is known into a timeout.

use std::sync::Arc;
use std::time::Duration;

use config::ConfigManager;
use state::{ActAction, ActId, NewAct};
use tadoru_core::Acting;
use tokio::sync::oneshot;

use crate::ApiState;
use crate::problem::Problem;
use crate::routes::now_seconds;

#[cfg(test)]
mod tests;

/// How long a route waits for the row of its act.
const BEGIN_WAIT: Duration = Duration::from_secs(3);

/// How long an answer waits for the end of its row. The write goes on past it.
const END_WAIT: Duration = Duration::from_secs(1);

/// The pauses before each try of a write that follows an act. A disk that was full or busy for a
/// moment then still gets the end of the row.
const TRIES: [Duration; 3] = match cfg!(test) {
    true => [
        Duration::ZERO,
        Duration::from_millis(50),
        Duration::from_millis(500),
    ],
    false => [
        Duration::ZERO,
        Duration::from_secs(5),
        Duration::from_secs(60),
    ],
};

// A slow body, the row, the act and its end fit in the bound of a request.
const _: () = assert!(
    10 + BEGIN_WAIT.as_secs() + crate::WRITE_TIMEOUT.as_secs() + END_WAIT.as_secs()
        < crate::REQUEST_TIMEOUT.as_secs()
);

/// What a route is about to do.
#[derive(Debug, Clone)]
pub(crate) enum What {
    /// With how long it lasts, or `None` until an enable.
    BlockingOff {
        seconds: Option<u64>,
    },
    BlockingOn,
    RefreshList(blocklist::SourceId),
    RefreshLists,
    /// With the checksum only where this server wrote it, so no text of a request is in the row.
    AcceptList(blocklist::SourceId, Option<blocklist::Checksum>),
    Flush(Reach),
    SetSecret(tadoru_core::ServerSecret),
    ClearSecret(tadoru_core::ServerSecret),
    /// The name of the key, as the list of the keys shows it.
    AddKey(String),
    RemoveKey(String),
    /// The pin is known at the end alone.
    MakeIdentity,
    Redact {
        column: query_log::Column,
        purge: bool,
    },
    ResumeClock,
    RefreshZone(zone::ZoneId),
}

/// How much a flush takes. The name is never in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reach {
    All,
    Name,
    Below,
}

impl What {
    /// The action, the object and the detail of the row.
    fn words(&self) -> (ActAction, Option<String>, Option<String>) {
        match self {
            Self::BlockingOff { seconds } => (
                ActAction::BlockingOff,
                None,
                Some(seconds.map_or_else(
                    || String::from("until an enable"),
                    |seconds| format!("{seconds} seconds"),
                )),
            ),
            Self::BlockingOn => (ActAction::BlockingOn, None, None),
            Self::RefreshList(id) => (ActAction::ListRefresh, Some(id.as_str().to_owned()), None),
            Self::RefreshLists => (ActAction::ListRefresh, Some(String::from("all")), None),
            Self::AcceptList(id, checksum) => (
                ActAction::ListAccept,
                Some(id.as_str().to_owned()),
                checksum.map(|checksum| checksum.to_string()),
            ),
            Self::Flush(reach) => (
                ActAction::CacheFlush,
                Some(String::from(match reach {
                    Reach::All => "all",
                    Reach::Name => "one name",
                    Reach::Below => "one name and below",
                })),
                None,
            ),
            Self::SetSecret(secret) => (ActAction::SecretSet, Some(secret.name().to_owned()), None),
            Self::ClearSecret(secret) => {
                (ActAction::SecretClear, Some(secret.name().to_owned()), None)
            }
            Self::AddKey(name) => (ActAction::TsigAdd, Some(name.clone()), None),
            Self::RemoveKey(name) => (ActAction::TsigRemove, Some(name.clone()), None),
            Self::MakeIdentity => (ActAction::TransferIdentity, None, None),
            Self::Redact { column, purge } => (
                ActAction::LogRedact,
                Some(column.label().to_owned()),
                purge.then(|| String::from("purge")),
            ),
            Self::ResumeClock => (ActAction::ClockResume, None, None),
            Self::RefreshZone(id) => (ActAction::ZoneRefresh, Some(id.as_str().to_owned()), None),
        }
    }

    /// The switch of blocking alone runs with no row.
    const fn runs_without_a_row(&self) -> bool {
        matches!(self, Self::BlockingOff { .. } | Self::BlockingOn)
    }
}

/// How an act ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Ended {
    Done,
    /// Done, with the object that the act knows at its end alone.
    DoneAs(String),
    /// Nothing changed, with a fixed code.
    Failed(&'static str),
    /// Nobody knows, so the row says that the act began and no more.
    Unknown,
}

/// The row of an act that is about to run, or none for the switch of blocking where the row could
/// not be written.
#[must_use = "an act that ended gets its end"]
pub(crate) struct Begun {
    config: Arc<ConfigManager>,
    id: Option<ActId>,
}

/// Write the row of `what`. Where this gives a problem, the act must not run.
pub(crate) async fn begin(state: &ApiState, by: &Acting, what: What) -> Result<Begun, Problem> {
    let config = Arc::clone(&state.config);
    let without = what.runs_without_a_row();
    let action = what.words().0.label();
    let (tell, told) = oneshot::channel();
    let store = Arc::clone(&config);
    let by = by.clone();
    let runtime = tokio::runtime::Handle::current();
    tokio::task::spawn_blocking(move || {
        #[cfg(test)]
        hooks::before_begin(&store.roots().state.path);
        let (action, object, detail) = what.words();
        let begun = store.acts().begin(&NewAct {
            action,
            object: object.as_deref(),
            detail: detail.as_deref(),
            by: &by,
            now: now(),
        });
        // Nobody waits any more: the wait passed, or the client went. So the act does not run, but
        // for the switch of blocking, which runs without waiting for its row.
        if let Err(Ok(Some(id))) = tell.send(begun)
            && !without
        {
            runtime.spawn(settled(store, id, Ended::Failed("not-started")));
        }
    });
    let id = match tokio::time::timeout(BEGIN_WAIT, told).await {
        Ok(Ok(Ok(id))) => id,
        Ok(Ok(Err(error))) => {
            tracing::error!(action, %error, "an act did not run, because the audit could not take its row");
            return Err(unavailable());
        }
        Ok(Err(_)) | Err(_) if without => {
            tracing::error!(
                action,
                "the audit did not take the row of this act in time, and the act runs"
            );
            None
        }
        Ok(Err(_)) | Err(_) => {
            tracing::error!(
                action,
                "an act did not run, because the audit did not take its row in time"
            );
            return Err(unavailable());
        }
    };
    Ok(Begun { config, id })
}

impl Begun {
    /// Write the end. The answer waits for it a second at most.
    pub(crate) async fn end(self, ended: Ended) {
        let Self { config, id } = self;
        let Some(id) = id else { return };
        let writing = tokio::spawn(settled(config, id, ended));
        let _ = tokio::time::timeout(END_WAIT, writing).await;
    }

    /// Stand between a worker and its route. The worker gets the sender, and the route waits on the
    /// receiver as long as it likes. `judge` reads how the act ended from the answer.
    ///
    /// The task of the relay outlives the request, and holds no permit and no charge.
    pub(crate) fn relay<T: Send + 'static>(
        self,
        judge: fn(&T) -> Ended,
    ) -> (oneshot::Sender<T>, oneshot::Receiver<T>, Untaken) {
        let (worker, answer) = oneshot::channel::<T>();
        let (mut hand, route) = oneshot::channel();
        let (untaken, never) = oneshot::channel();
        tokio::spawn(async move {
            let mut answer = answer;
            let answered = tokio::select! {
                biased;
                answered = &mut answer => answered,
                () = hand.closed() => {
                    tracing::debug!(target: "api::acts", "the caller of an act went away, and the act goes on");
                    answer.await
                }
            };
            match answered {
                Ok(answer) => {
                    let ended = judge(&answer);
                    let _ = hand.send(answer);
                    self.end(ended).await;
                }
                // The worker went with no answer, or never got the ask. The route alone knows which.
                // The route stops its wait first, as it says so only after it.
                Err(_) => {
                    drop(hand);
                    let ended = never.await.map_or(Ended::Unknown, Ended::Failed);
                    self.end(ended).await;
                }
            }
        });
        (worker, route, Untaken(untaken))
    }

    /// Run `act` in a task of its own, which ends the row also where nobody waits for it any more.
    /// The receiver fails where the act panicked, and then nobody knows how it ended.
    pub(crate) fn run<T: Send + 'static>(
        self,
        act: impl Future<Output = T> + Send + 'static,
        judge: fn(&T) -> Ended,
    ) -> oneshot::Receiver<T> {
        let (hand, route) = oneshot::channel();
        tokio::spawn(async move {
            let answer = act.await;
            let ended = judge(&answer);
            let _ = hand.send(answer);
            self.end(ended).await;
        });
        route
    }
}

/// Says that no worker took the ask, so nothing ran. Dropped, nobody knows.
#[derive(Debug)]
pub(crate) struct Untaken(oneshot::Sender<&'static str>);

impl Untaken {
    pub(crate) fn because(self, code: &'static str) {
        let _ = self.0.send(code);
    }
}

/// Write the end of row `id`, with a few tries. The act is over, so an error is a line and no more. A
/// second write of an end changes nothing, so a try whose answer was lost can come again.
async fn settled(config: Arc<ConfigManager>, id: ActId, ended: Ended) {
    if ended == Ended::Unknown {
        return;
    }
    let at = now();
    let wrote = tried(move || {
        let ended = match &ended {
            Ended::Done => Ok(None),
            Ended::DoneAs(object) => Ok(Some(object.as_str())),
            Ended::Failed(code) => Err(*code),
            Ended::Unknown => return Ok(()),
        };
        config.acts().end(id, ended, at)
    })
    .await;
    if let Err(error) = wrote {
        tracing::error!(
            error,
            "the audit could not take the end of an act, so its row says that it began"
        );
    }
}

/// Run `write` on the blocking pool until it works, at most once after each pause of [`TRIES`]. It
/// gives the last error as text.
pub(crate) async fn tried(
    write: impl Fn() -> Result<(), state::StoreError> + Send + Sync + 'static,
) -> Result<(), String> {
    let write = Arc::new(write);
    let mut last = String::new();
    for pause in TRIES {
        tokio::time::sleep(pause).await;
        let write = Arc::clone(&write);
        match tokio::task::spawn_blocking(move || write()).await {
            Ok(Ok(())) => return Ok(()),
            Ok(Err(error)) => last = error.to_string(),
            Err(error) => return Err(crate::problem::ended(&error).to_string()),
        }
    }
    Err(last)
}

fn now() -> tadoru_core::UnixSeconds {
    tadoru_core::UnixSeconds::new(now_seconds())
}

/// The act did not run, because its row could not be written.
fn unavailable() -> Problem {
    Problem::new(
        axum::http::StatusCode::SERVICE_UNAVAILABLE,
        "audit-unavailable",
        "The audit cannot take a row",
        "the row of this act could not be written, so the act did not run and nothing changed. The \
         log of the server says why, such as a full disk",
    )
}

#[cfg(test)]
pub(crate) mod hooks {
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;
    use std::time::Duration;

    /// The state roots whose next begin waits before it writes, for the tests of a slow audit.
    static SLOW: Mutex<Vec<(PathBuf, Duration)>> = Mutex::new(Vec::new());

    pub(crate) fn slow_next_begin(state_root: &Path, by: Duration) {
        SLOW.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((state_root.to_path_buf(), by));
    }

    pub(super) fn before_begin(state_root: &Path) {
        let slow = {
            let mut slow = SLOW
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            slow.iter()
                .position(|(root, _)| root == state_root)
                .map(|at| slow.swap_remove(at).1)
        };
        if let Some(slow) = slow {
            std::thread::sleep(slow);
        }
    }
}
