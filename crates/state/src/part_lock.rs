//! The mutex of the connection of a part, and the one take of it.
//!
//! Each owner type of a part holds its one connection in a [`PartLock`], and every take of it goes
//! through [`PartLock::take`] or, for a write with a deadline, [`PartLock::take_by`]. A transaction
//! of a part takes no mutex of another part: a thread that waits for a mutex while it holds the
//! write lock of the file can wait for a thread that holds that mutex and waits for the write lock.
//! So in a build with debug assertions, as the tests run, a take marks the thread with its part and
//! its lock from the take to the release, and a take of the mutex of another part on a marked
//! thread panics before it waits. So does a second take of the same lock, which waits for itself,
//! and a take of another copy of the same part, unless it comes through
//! [`PartLock::take_beside_a_copy`], which names the copy. The mark comes off in a rollback and a
//! panic too.
//!
//! A `std::sync::Mutex` has no timed take, so the connection moves out of the lock for the length
//! of a take and back at its end, and the waiters wait on a condition.

use std::marker::PhantomData;
use std::ops::{Deref, DerefMut};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};

use rusqlite::Connection;
use sqlite_base::part::Part;
use sqlite_base::write::{self, Deadline, Marked, Take};

use crate::error::StoreError;

/// The mutex of the connection of a part.
#[derive(Debug)]
pub(crate) struct PartLock {
    part: Part,
    /// The connection, or `None` while a take holds it.
    free: Mutex<Option<Connection>>,
    freed: Condvar,
}

impl PartLock {
    pub(crate) fn new(part: Part, connection: Connection) -> Self {
        Self {
            part,
            free: Mutex::new(Some(connection)),
            freed: Condvar::new(),
        }
    }

    /// Take the connection, with no deadline: for a read, and for a write of a store that runs no
    /// transaction of the queue yet.
    ///
    /// # Panics
    ///
    /// In a build with debug assertions, where the thread holds the mutex of a part: of another
    /// part, of this lock, or of another copy of this part.
    pub(crate) fn take(&self) -> Taken<'_> {
        self.wait_for(Take::Alone)
    }

    fn wait_for(&self, take: Take) -> Taken<'_> {
        write::taking(self.part, self.identity(), take);
        let mut free = self.free();
        loop {
            if let Some(connection) = free.take() {
                drop(free);
                return self.taken(connection, take);
            }
            free = self
                .freed
                .wait(free)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Take the connection by `deadline`, the deadline of a write from its ask.
    ///
    /// # Errors
    ///
    /// [`StoreError::Failed`] where the deadline passes first. The write then writes nothing.
    ///
    /// # Panics
    ///
    /// As [`PartLock::take`].
    pub(crate) fn take_by(&self, deadline: Deadline) -> Result<Taken<'_>, StoreError> {
        write::taking(self.part, self.identity(), Take::Alone);
        let mut free = self.free();
        loop {
            // The clock comes before the grant, so a write whose deadline passed never takes the
            // connection, even where it is free.
            let left = deadline.left();
            if left.is_zero() {
                return Err(StoreError::Failed {
                    operation: "waiting to write",
                    problem: format!(
                        "the write passed its deadline at the connection of the part {}, and \
                         wrote nothing",
                        self.part
                    ),
                });
            }
            if let Some(connection) = free.take() {
                drop(free);
                return Ok(self.taken(connection, Take::Alone));
            }
            free = self
                .freed
                .wait_timeout(free, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
            free = hooks::woke(self, free);
        }
    }

    /// The connection, for a close. `None` only where a take was forgotten and never ended.
    pub(crate) fn into_inner(self) -> Option<Connection> {
        self.free
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn taken(&self, connection: Connection, take: Take) -> Taken<'_> {
        Taken {
            lock: self,
            connection: Some(connection),
            _mark: write::mark(self.part, self.identity(), take),
            _thread: PhantomData,
        }
    }

    /// The identity of this lock in the mark of a thread: its address, which stays while a take
    /// borrows it.
    fn identity(&self) -> usize {
        std::ptr::from_ref(self).addr()
    }

    fn free(&self) -> MutexGuard<'_, Option<Connection>> {
        // Held only to move the connection in or out, so a panic cannot leave it half done.
        self.free.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A take of the connection of a part. Its drop puts the connection back, wakes the waiters, and
/// takes the mark of the thread off. It stays on the thread that took it.
#[derive(Debug)]
pub(crate) struct Taken<'a> {
    lock: &'a PartLock,
    connection: Option<Connection>,
    _mark: Marked,
    _thread: PhantomData<*const ()>,
}

impl Deref for Taken<'_> {
    type Target = Connection;

    fn deref(&self) -> &Connection {
        match &self.connection {
            Some(connection) => connection,
            None => unreachable!("a take holds its connection until its drop"),
        }
    }
}

impl DerefMut for Taken<'_> {
    fn deref_mut(&mut self) -> &mut Connection {
        match &mut self.connection {
            Some(connection) => connection,
            None => unreachable!("a take holds its connection until its drop"),
        }
    }
}

impl Drop for Taken<'_> {
    fn drop(&mut self) {
        *self.lock.free() = self.connection.take();
        // Every waiter: one whose deadline passed gives up, and must not take the only wake.
        self.lock.freed.notify_all();
    }
}

/// A build without the hooks of the tests has their fallback: a timed wait goes on with the lock
/// that it woke with.
#[cfg(not(any(test, all(debug_assertions, feature = "test-support"))))]
mod hooks {
    use std::sync::MutexGuard;

    use rusqlite::Connection;

    use super::PartLock;

    #[inline(always)]
    pub(super) fn woke<'a>(
        _: &'a PartLock,
        free: MutexGuard<'a, Option<Connection>>,
    ) -> MutexGuard<'a, Option<Connection>> {
        free
    }
}

/// The takes that only the hooks of the tests make, and the hook of a test after each timed wait.
/// Only a test build and a debug build with the feature `test-support` hold them.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
mod hooks {
    use std::sync::MutexGuard;

    use rusqlite::Connection;
    use sqlite_base::write::{self, Take};

    use super::{PartLock, Taken};

    impl PartLock {
        /// [`PartLock::take`] on a thread that may hold the mutex of another copy of this part,
        /// such as the witness of the node beside the witness of an archive: the one way in that
        /// names the copy. No path but the hooks of the tests holds two copies of one part at once
        /// today.
        ///
        /// # Panics
        ///
        /// In a build with debug assertions, where the thread holds the mutex of another part or
        /// of this lock.
        pub(crate) fn take_beside_a_copy(&self) -> Taken<'_> {
            self.wait_for(Take::BesideACopy)
        }

        /// Take the connection where no take holds it, with no wait. Only the tests ask whether a
        /// call holds the mutex.
        ///
        /// # Panics
        ///
        /// As [`PartLock::take`].
        pub(crate) fn try_take(&self) -> Option<Taken<'_>> {
            write::taking(self.part, self.identity(), Take::Alone);
            let connection = self.free().take()?;
            Some(self.taken(connection, Take::Alone))
        }
    }

    /// After a timed wait of [`PartLock::take_by`], with the lock let go: the hook of a test runs,
    /// and the wait goes on with the lock taken again.
    #[cfg(test)]
    pub(super) fn woke<'a>(
        lock: &'a PartLock,
        free: MutexGuard<'a, Option<Connection>>,
    ) -> MutexGuard<'a, Option<Connection>> {
        drop(free);
        super::tests::woke();
        lock.free()
    }

    /// Outside the tests of this crate, a timed wait goes on with the lock that it woke with.
    #[cfg(not(test))]
    #[inline(always)]
    pub(super) fn woke<'a>(
        _: &'a PartLock,
        free: MutexGuard<'a, Option<Connection>>,
    ) -> MutexGuard<'a, Option<Connection>> {
        free
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
