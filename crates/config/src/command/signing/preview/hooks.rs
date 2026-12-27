//! What a test does while a preview reads the records.

use std::cell::{Cell, RefCell};

use zone::ZoneId;
use zone_store::journal::held::Unread;

thread_local! {
    /// What comes right before each look at the name under the lock, until it gives `false`.
    pub(in crate::command::signing) static LOOKS: RefCell<Option<Box<dyn FnMut() -> bool>>> =
        const { RefCell::new(None) };
    /// What comes after each read of the records, until it gives `false`.
    pub(in crate::command::signing) static RECORDS_READ: RefCell<Option<Box<dyn FnMut() -> bool>>> =
        const { RefCell::new(None) };
    /// Whether the second read of a journal, which looks for the proof of a damage, finds no room.
    pub(in crate::command::signing) static NO_PROOF: Cell<bool> = const { Cell::new(false) };
}

/// Run [`RECORDS_READ`].
pub(in crate::command::signing) fn records_read() {
    let hook = RECORDS_READ.with(|hook| hook.borrow_mut().take());
    if let Some(mut hook) = hook
        && hook()
    {
        RECORDS_READ.with(|again| *again.borrow_mut() = Some(hook));
    }
}

/// Run [`LOOKS`].
pub(in crate::command::signing) fn looks() {
    let hook = LOOKS.with(|hook| hook.borrow_mut().take());
    if let Some(mut hook) = hook
        && hook()
    {
        LOOKS.with(|again| *again.borrow_mut() = Some(hook));
    }
}

/// The failure of the second read of the journal of `id`, where [`NO_PROOF`] asks for it.
pub(in crate::command::signing) fn proof_read(id: &ZoneId) -> Result<(), Unread> {
    match NO_PROOF.get() {
        true => Err(Unread::NoRoom {
            path: id.as_str().into(),
            length: u64::MAX,
        }),
        false => Ok(()),
    }
}
