//! What a test of this crate sees of a read and does to a make: how many reads waited for the open
//! permit of a control, and a step that runs where the worker of a make starts, before it reads the
//! time. Each control is counted by its permit, and each step is kept by its door, only while a test
//! holds it, so tests that run at once do not meet. A build that is not a test of this crate counts
//! nothing and runs no step.

/// The one open permit of a control.
#[cfg(test)]
type Opening = std::sync::Arc<tokio::sync::Semaphore>;

#[cfg(test)]
static WAITERS: std::sync::Mutex<Vec<(usize, usize)>> = std::sync::Mutex::new(Vec::new());

/// The key of the control whose permit is `opening`.
#[cfg(test)]
fn key_of(opening: &Opening) -> usize {
    std::sync::Arc::as_ptr(opening) as usize
}

/// A read of the control whose permit is `opening` waits for that permit.
#[cfg(test)]
pub(super) fn waiting(opening: &Opening) {
    let key = key_of(opening);
    if let Ok(mut waiters) = WAITERS.lock()
        && let Some((_, count)) = waiters.iter_mut().find(|(counted, _)| *counted == key)
    {
        *count += 1;
    }
}

#[cfg(not(test))]
#[inline(always)]
pub(super) fn waiting(_: &std::sync::Arc<tokio::sync::Semaphore>) {}

/// Count the reads that wait for the permit `opening`, until this drops.
#[cfg(test)]
pub(super) fn count(opening: &Opening) -> Counted {
    let key = key_of(opening);
    if let Ok(mut waiters) = WAITERS.lock() {
        waiters.retain(|(counted, _)| *counted != key);
        waiters.push((key, 0));
    }
    Counted(key)
}

/// The count of [`count`], which goes as this drops, so a later control at the same address starts
/// from nothing.
#[cfg(test)]
#[must_use = "the count goes as this drops"]
#[derive(Debug)]
pub(super) struct Counted(usize);

#[cfg(test)]
impl Counted {
    /// The reads that waited for the permit since the count began.
    pub(super) fn waiters(&self) -> usize {
        WAITERS
            .lock()
            .ok()
            .and_then(|waiters| {
                waiters
                    .iter()
                    .find(|(counted, _)| *counted == self.0)
                    .map(|(_, count)| *count)
            })
            .unwrap_or(0)
    }
}

#[cfg(test)]
impl Drop for Counted {
    fn drop(&mut self) {
        if let Ok(mut waiters) = WAITERS.lock() {
            waiters.retain(|(counted, _)| *counted != self.0);
        }
    }
}

/// A step of a test, which gets the deadline of the store of the make.
#[cfg(test)]
type Step = std::sync::Arc<dyn Fn(std::time::Instant) + Send + Sync>;

#[cfg(test)]
static STARTS: std::sync::Mutex<Vec<(usize, Step)>> = std::sync::Mutex::new(Vec::new());

/// The key of the control whose door is `door`: the address of what the door points at.
#[cfg(test)]
fn door_key(door: &std::sync::Arc<dyn super::IdentityDoor>) -> usize {
    std::sync::Arc::as_ptr(door).cast::<()>() as usize
}

/// The worker of a make over `door` starts, with the deadline of the store `deadline`. The step of
/// the test for that door runs here, outside the lock of the steps.
#[cfg(test)]
pub(super) fn starting(
    door: &std::sync::Arc<dyn super::IdentityDoor>,
    deadline: std::time::Instant,
) {
    let key = door_key(door);
    let step = STARTS.lock().ok().and_then(|starts| {
        starts
            .iter()
            .find(|(kept, _)| *kept == key)
            .map(|(_, step)| std::sync::Arc::clone(step))
    });
    if let Some(step) = step {
        step(deadline);
    }
}

#[cfg(not(test))]
#[inline(always)]
pub(super) fn starting(_: &std::sync::Arc<dyn super::IdentityDoor>, _: std::time::Instant) {}

/// Run `step` where each worker of a make over `door` starts, until this drops.
#[cfg(test)]
pub(super) fn at_start(
    door: &std::sync::Arc<dyn super::IdentityDoor>,
    step: impl Fn(std::time::Instant) + Send + Sync + 'static,
) -> Started {
    let key = door_key(door);
    if let Ok(mut starts) = STARTS.lock() {
        starts.retain(|(kept, _)| *kept != key);
        starts.push((key, std::sync::Arc::new(step)));
    }
    Started(key)
}

/// The step of [`at_start`], which goes as this drops, so a later door at the same address runs
/// none.
#[cfg(test)]
#[must_use = "the step goes as this drops"]
#[derive(Debug)]
pub(super) struct Started(usize);

#[cfg(test)]
impl Drop for Started {
    fn drop(&mut self) {
        if let Ok(mut starts) = STARTS.lock() {
            starts.retain(|(kept, _)| *kept != self.0);
        }
    }
}
