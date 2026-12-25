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
/// runs before a step or after it did its work, and every step that was reached.
#[derive(Default)]
pub struct Faults {
    failing: Mutex<Vec<Fault>>,
    /// The place in `seen` of the one step that fails, and when.
    failing_at: Mutex<Option<(usize, When)>>,
    held: Mutex<Option<Hold>>,
    beside: Mutex<Option<Beside>>,
    seen: Mutex<Vec<Step>>,
}

/// A step that fails, when, and with which code.
type Fault = (Step, When, i32);

/// What a test runs once beside the first one of these steps, and when.
type Beside = (Vec<Step>, When, Box<dyn FnOnce() + Send>);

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
        self.fail_with(step, when, INJECTED);
    }

    /// [`Faults::fail`] with the code `code`.
    pub(crate) fn fail_with(&self, step: Step, when: When, code: i32) {
        self.failing.lock().unwrap().push((step, when, code));
    }

    /// Make the step number `at` fail, counted from the last [`Faults::clear`], whatever step it is.
    #[cfg(test)]
    pub(crate) fn fail_at(&self, at: usize, when: When) {
        *self.failing_at.lock().unwrap() = Some((at, when));
    }

    #[cfg(test)]
    pub(crate) fn clear(&self) {
        self.failing.lock().unwrap().clear();
        *self.failing_at.lock().unwrap() = None;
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
        *self.beside.lock().unwrap() = Some((vec![step], When::After, Box::new(run)));
    }

    /// Run `run` once, right before the next run of `step`.
    #[cfg(test)]
    pub(crate) fn before_step(&self, step: Step, run: impl FnOnce() + Send + 'static) {
        self.before_any(&[step], run);
    }

    /// Run `run` once, right before the next step that is one of `steps`.
    #[cfg(test)]
    pub(crate) fn before_any(&self, steps: &[Step], run: impl FnOnce() + Send + 'static) {
        *self.beside.lock().unwrap() = Some((steps.to_vec(), When::Before, Box::new(run)));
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
        self.run_beside(step, When::Before);
        self.strike(step, When::Before)
    }

    pub(super) fn after(&self, step: Step) -> Result<(), Failed> {
        self.run_beside(step, When::After);
        self.strike(step, When::After)
    }

    fn run_beside(&self, step: Step, when: When) {
        let run = {
            let mut beside = self.beside.lock().unwrap();
            match beside.as_ref() {
                Some((steps, at, _)) if *at == when && steps.contains(&step) => beside.take(),
                _ => None,
            }
        };
        if let Some((_, _, run)) = run {
            run();
        }
    }

    fn strike(&self, step: Step, when: When) -> Result<(), Failed> {
        let place = self.seen.lock().unwrap().len() - 1;
        let at = *self.failing_at.lock().unwrap() == Some((place, when));
        let code = (self.failing.lock().unwrap().iter())
            .find(|fault| (fault.0, fault.1) == (step, when))
            .map(|fault| fault.2);
        match code.or(at.then_some(INJECTED)) {
            Some(code) => Err(Failed {
                step,
                cause: Cause::System(Some(code)),
            }),
            None => Ok(()),
        }
    }
}
