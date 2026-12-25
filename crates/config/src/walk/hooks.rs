//! The hooks of the tests of the walk: a change that a test makes at each point of a step, in the
//! window itself, and a sync of a directory that fails. Only a test of this crate builds it, and
//! `walk.rs` holds the fallbacks of every other build, which give what the walk does alone.

use std::cell::{Cell, RefCell};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use super::Point;

type Hook = Box<dyn FnMut(&Path, Point)>;

thread_local! {
    /// The hook of a test on this thread ([`hook`]).
    static HOOK: RefCell<Option<Hook>> = const { RefCell::new(None) };
    /// Whether the next sync of a directory through [`super::Directory::sync`] fails, for a test
    /// ([`fail_next_sync`]).
    static FAIL_SYNC: Cell<Option<u32>> = const { Cell::new(None) };
    /// Whether the disk of a test on this thread offers no exchange of two names
    /// ([`without_exchange`]).
    static NO_EXCHANGE: Cell<bool> = const { Cell::new(false) };
    /// Whether that test had the line of such a disk already.
    static SAID: AtomicBool = const { AtomicBool::new(false) };
    /// Whether the disk of a test on this thread takes no hard link ([`without_links`]).
    static NO_LINKS: Cell<bool> = const { Cell::new(false) };
}

/// Run `f` as on a disk that cannot exchange two names in one step, or refuse a rename over a name
/// that is taken.
pub(crate) fn without_exchange<T>(f: impl FnOnce() -> T) -> T {
    NO_EXCHANGE.with(|off| off.set(true));
    SAID.with(|said| said.store(false, Ordering::Relaxed));
    let done = f();
    NO_EXCHANGE.with(|off| off.set(false));
    done
}

/// Whether a test asked for a disk with no exchange.
#[cfg_attr(not(unix), allow(dead_code))]
pub(super) fn no_exchange() -> bool {
    NO_EXCHANGE.with(Cell::get)
}

/// Whether this is the first write of the test on a disk that cannot exchange two names.
#[cfg_attr(not(unix), allow(dead_code))]
pub(super) fn first_without_exchange() -> bool {
    SAID.with(super::first)
}

/// Run `f` as on a disk that takes no hard link where a file is put at a free name.
pub(crate) fn without_links<T>(f: impl FnOnce() -> T) -> T {
    NO_LINKS.with(|off| off.set(true));
    let done = f();
    NO_LINKS.with(|off| off.set(false));
    done
}

/// Whether a test asked for a disk with no hard links.
#[cfg_attr(not(unix), allow(dead_code))]
pub(super) fn no_links() -> bool {
    NO_LINKS.with(Cell::get)
}

/// Clears the hook of this thread when it drops, so a test that fails leaves no hook behind.
pub(crate) struct Hooked;

impl Drop for Hooked {
    fn drop(&mut self) {
        HOOK.with(|hook| hook.borrow_mut().take());
    }
}

/// Call `change` with the path of each step at each [`Point`], on this thread, until the guard
/// drops.
pub(crate) fn hook(change: impl FnMut(&Path, Point) + 'static) -> Hooked {
    HOOK.with(|hook| *hook.borrow_mut() = Some(Box::new(change)));
    Hooked
}

/// Make the next sync of a directory through [`super::Directory::sync`] on this thread fail, for a
/// test of a copy that is published but not yet durable.
pub(crate) fn fail_next_sync() {
    fail_sync_after(0);
}

/// Make the sync after the next `passed` ones through [`super::Directory::sync`] on this thread
/// fail.
pub(crate) fn fail_sync_after(passed: u32) {
    FAIL_SYNC.with(|fail| fail.set(Some(passed)));
}

/// Whether a test asked the next sync of a directory to fail.
#[cfg_attr(not(unix), allow(dead_code))]
pub(super) fn sync_fails() -> bool {
    FAIL_SYNC.with(|fail| match fail.get() {
        Some(0) => {
            fail.set(None);
            true
        }
        Some(passed) => {
            fail.set(Some(passed - 1));
            false
        }
        None => false,
    })
}

/// A step of a walk reached `point`, at `path`: run the hook of a test there, where it set one.
pub(super) fn reached(path: &Path, point: Point) {
    let taken = HOOK.with(|hook| hook.borrow_mut().take());
    if let Some(mut change) = taken {
        change(path, point);
        HOOK.with(|hook| {
            hook.borrow_mut().get_or_insert(change);
        });
    }
}
