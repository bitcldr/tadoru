//! The faults of the files of the secrets, for the steps that a test process cannot make fail: a
//! test makes a step fail, holds it, or runs code after it, and reads every step reached.

use std::sync::Mutex;

use super::*;

/// When a fault strikes: before its step, or after the step did its work.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum When {
    Before,
    After,
}

/// The faults of one [`Files`]: the steps that fail, a step that waits for the test, what a test
/// runs after a step did its work, and every step that was reached.
#[derive(Default)]
pub struct Faults {
    failing: Mutex<Vec<(Step, When)>>,
    held: Mutex<Option<Hold>>,
    after: Mutex<Option<AfterStep>>,
    seen: Mutex<Vec<Step>>,
}

/// What a test runs after a step, and the step.
type AfterStep = (Step, Box<dyn FnOnce() + Send>);

/// How long a held step waits for the test at most, so a test that fails cannot hold its thread.
pub(crate) const HELD_AT_MOST: std::time::Duration = std::time::Duration::from_secs(10);

/// A step that tells the test it was reached, and waits until the test lets it go.
struct Hold {
    step: Step,
    reached: tokio::sync::oneshot::Sender<()>,
    release: std::sync::mpsc::Receiver<()>,
}

/// The code of an injected failure: EIO.
pub const INJECTED: i32 = 5;

impl Faults {
    /// Make `step` fail at `when`, each time it runs, until [`Faults::clear`].
    pub fn fail(&self, step: Step, when: When) {
        self.failing.lock().unwrap().push((step, when));
    }

    #[cfg(test)]
    pub(crate) fn clear(&self) {
        self.failing.lock().unwrap().clear();
        self.seen.lock().unwrap().clear();
    }

    /// Hold the next run of `step`: the answer tells when it is reached, and a send on the sender
    /// lets it go.
    #[cfg(test)]
    pub(crate) fn hold(
        &self,
        step: Step,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        std::sync::mpsc::Sender<()>,
    ) {
        let (reached, reaching) = tokio::sync::oneshot::channel();
        let (releasing, release) = std::sync::mpsc::channel();
        *self.held.lock().unwrap() = Some(Hold {
            step,
            reached,
            release,
        });
        (reaching, releasing)
    }

    /// Run `run` once, after the next run of `step` did its work and before the step after it.
    #[cfg(test)]
    pub(crate) fn after_step(&self, step: Step, run: impl FnOnce() + Send + 'static) {
        *self.after.lock().unwrap() = Some((step, Box::new(run)));
    }

    /// Each step reached since the last [`Faults::clear`].
    #[cfg(test)]
    pub(crate) fn seen(&self) -> Vec<Step> {
        self.seen.lock().unwrap().clone()
    }

    pub(super) fn before(&self, step: Step) -> Result<(), Failed> {
        self.seen.lock().unwrap().push(step);
        let held = {
            let mut held = self.held.lock().unwrap();
            match held.as_ref().is_some_and(|hold| hold.step == step) {
                true => held.take(),
                false => None,
            }
        };
        if let Some(hold) = held {
            let _ = hold.reached.send(());
            let _ = hold.release.recv_timeout(HELD_AT_MOST);
        }
        self.strike(step, When::Before)
    }

    pub(super) fn after(&self, step: Step) -> Result<(), Failed> {
        let run = {
            let mut after = self.after.lock().unwrap();
            match after.as_ref().is_some_and(|(at, _)| *at == step) {
                true => after.take().map(|(_, run)| run),
                false => None,
            }
        };
        if let Some(run) = run {
            run();
        }
        self.strike(step, When::After)
    }

    fn strike(&self, step: Step, when: When) -> Result<(), Failed> {
        match self.failing.lock().unwrap().contains(&(step, when)) {
            true => Err(Failed {
                step,
                cause: Cause::System(Some(INJECTED)),
            }),
            false => Ok(()),
        }
    }
}
