//! The hook of the tests of the reads: a check of their own on each row that a page decodes, such
//! as an id at the edge of a page, or a pause at the first row while the writer seals and deletes.
//!
//! A test sets it on the thread of the read, inside the job, so it reaches that read alone. A
//! second hook notes each frame that a page decodes.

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

/// The frames that a page decodes, by their segment and their number, where a test notes them.
#[cfg(test)]
pub(crate) type Decoded = std::sync::Arc<std::sync::Mutex<Vec<(u64, u32)>>>;

#[cfg(test)]
std::thread_local! {
    static DECODED: std::cell::RefCell<Option<Decoded>> = const { std::cell::RefCell::new(None) };
}

/// Run `read` on this thread with each frame that it decodes noted in `decoded`, and stop the
/// notes after, also where `read` panics.
#[cfg(test)]
pub(crate) fn noting<T>(decoded: Decoded, read: impl FnOnce() -> T) -> T {
    struct Clear;
    impl Drop for Clear {
        fn drop(&mut self) {
            DECODED.with(|held| *held.borrow_mut() = None);
        }
    }
    DECODED.with(|held| *held.borrow_mut() = Some(decoded));
    let _clear = Clear;
    read()
}

/// The notes of the decodes of every read of the tree of a root, as a test of the reads of a flow
/// asks for them: those reads run on the threads of the reads, which no thread of the test reaches.
#[cfg(test)]
static TREES: std::sync::Mutex<Vec<(std::path::PathBuf, Decoded)>> =
    std::sync::Mutex::new(Vec::new());

/// Note each frame that a read of the tree at `root` decodes in `decoded`, until the guard drops.
#[cfg(test)]
pub(crate) fn noting_tree(root: &std::path::Path, decoded: Decoded) -> impl Drop + use<> {
    struct Forget(std::path::PathBuf);
    impl Drop for Forget {
        fn drop(&mut self) {
            TREES
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .retain(|(root, _)| *root != self.0);
        }
    }
    TREES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push((root.to_path_buf(), decoded));
    Forget(root.to_path_buf())
}

/// Note a decode of the frame `number` of the segment `segment` of the tree at `root`, where a
/// test asked for it on this thread or for that tree.
#[cfg(test)]
pub(super) fn decoded(root: &std::path::Path, segment: u64, number: u32) {
    let note = |decoded: &Decoded| {
        decoded
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((segment, number));
    };
    DECODED.with(|held| held.borrow().as_ref().map(note));
    TREES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .filter(|(at, _)| at == root)
        .for_each(|(_, decoded)| note(decoded));
}

#[cfg(not(test))]
pub(super) const fn decoded(_: &std::path::Path, _: u64, _: u32) {}
