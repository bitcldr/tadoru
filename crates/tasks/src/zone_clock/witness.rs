//! The witness of a set clock that signatures and waits ask: the file that the active revision names.
//!
//! The gate of the server has a witness too, and it can be the default file: its watch begins before
//! a revision is active, because the start needs it that early. A signature must not rest on that
//! file where the revision names another one.
//!
//! The file is read at the start and by one task, and never by a call that holds a lock: a path on a
//! mount that hangs then stops no expiry, no resume and no stop.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tadoru_core::Revision;
use zone_store::zone_clock::SharedClock;

/// How often the task looks for the file.
const EVERY: Duration = Duration::from_secs(1);

/// Whether a file is there, as `Path::try_exists` says it.
type Exists = Box<dyn Fn(&Path) -> io::Result<bool> + Send + Sync>;

/// The witness, and the answer of the last look.
pub(super) struct Witness {
    /// The active revision and the path that it names now. It reads memory alone.
    active: Box<dyn Fn() -> (Revision, Option<PathBuf>) + Send + Sync>,
    exists: Exists,
    /// The revision of the start, where its file was surely not there. A path that goes away and
    /// comes back between two looks has a new revision, so no look has to see the way.
    absent_under: Option<Revision>,
    answer: arc_swap::ArcSwap<Answer>,
}

/// What a look found, of one path.
struct Answer {
    path: Option<PathBuf>,
    /// The file was there. It stays so for this path: a witness never goes away while the host runs.
    seen: bool,
    /// The start surely did not find it, and a look then did, under the revision of the start.
    came: bool,
}

/// What the witness says now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Word {
    /// The file of the active revision was seen.
    pub(super) seen: bool,
    /// It came in this run, under the revision of the start, which surely did not find it.
    pub(super) came: bool,
}

impl Witness {
    /// The witness at the start, after one look.
    pub(super) fn at_start(
        active: impl Fn() -> (Revision, Option<PathBuf>) + Send + Sync + 'static,
        exists: impl Fn(&Path) -> io::Result<bool> + Send + Sync + 'static,
    ) -> Self {
        let (revision, path) = active();
        let found = path.as_deref().map(&exists);
        let absent_under = matches!(found, Some(Ok(false))).then_some(revision);
        let answer = Answer {
            path,
            seen: matches!(found, Some(Ok(true))),
            came: false,
        };
        Self {
            active: Box::new(active),
            exists: Box::new(exists),
            absent_under,
            answer: arc_swap::ArcSwap::from_pointee(answer),
        }
    }

    /// What the last look says of the active path. It reads no file, and a path that no look saw yet
    /// is no witness.
    pub(super) fn word(&self) -> Word {
        let answer = self.answer.load();
        let seen = answer.seen && (self.active)().1 == answer.path;
        Word {
            seen,
            came: seen && answer.came,
        }
    }

    /// One look at the file, for the one task that looks.
    fn look(&self) {
        let last = self.answer.load();
        let (revision, path) = (self.active)();
        let same = last.path == path;
        if same && last.seen {
            return;
        }
        // An error of the look is no witness.
        let seen = path
            .as_deref()
            .is_some_and(|path| (self.exists)(path).unwrap_or(false));
        if seen || !same {
            self.answer.store(Arc::new(Answer {
                path,
                seen,
                came: seen && self.absent_under == Some(revision),
            }));
        }
    }
}

/// Look at the file of the active revision again and again, on the blocking pool, and then at the
/// verdict of the gate of `clock`, which can change with the file or with the time alone.
pub(super) async fn watch(witness: Arc<Witness>, clock: Arc<SharedClock>) {
    let mut interval = tokio::time::interval(EVERY);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        interval.tick().await;
        let (witness, clock) = (Arc::clone(&witness), Arc::clone(&clock));
        // A look that panics gives no answer, and the next one tries again.
        let _ = tokio::task::spawn_blocking(move || {
            witness.look();
            clock.look_at_gate();
        })
        .await;
    }
}

#[cfg(test)]
mod tests;
