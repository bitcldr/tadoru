//! What a test of this crate sees of a read: how many reads waited for the open permit of a
//! control. Each control is counted by its permit, and only while a test counts it, so tests that
//! run at once do not meet. A build that is not a test of this crate counts nothing.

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
