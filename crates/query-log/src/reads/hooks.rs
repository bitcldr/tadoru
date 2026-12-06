//! The hook of the tests of the reads: a check of their own on each row that a page decodes, such
//! as an id at the edge of a page, or a pause at the first row while the writer seals and deletes.
//!
//! A test sets it on the thread of the read, inside the job, so it reaches that read alone.

#[cfg(test)]
use crate::frame::Row;

#[cfg(test)]
type Check = Box<dyn Fn(&Row<'_>) -> bool>;

#[cfg(test)]
std::thread_local! {
    static KEEP: std::cell::RefCell<Option<Check>> = const { std::cell::RefCell::new(None) };
}

/// Run `read` on this thread with `keep` as the check of each row, and take it away after, also
/// where `read` panics.
#[cfg(test)]
pub(crate) fn keeping<T>(keep: Check, read: impl FnOnce() -> T) -> T {
    struct Clear;
    impl Drop for Clear {
        fn drop(&mut self) {
            KEEP.with(|held| *held.borrow_mut() = None);
        }
    }
    KEEP.with(|held| *held.borrow_mut() = Some(keep));
    let _clear = Clear;
    read()
}

/// Whether the check of a test keeps `row`: always outside the tests.
#[cfg(test)]
pub(super) fn keeps(row: &Row<'_>) -> bool {
    KEEP.with(|held| held.borrow().as_ref().is_none_or(|keep| keep(row)))
}

#[cfg(not(test))]
pub(super) const fn keeps(_: &crate::frame::Row<'_>) -> bool {
    true
}
