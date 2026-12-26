//! The hooks of the replay of the journals: the check of a generation against its files alone,
//! which a build before the replay of the check made, and the fault of the cut of a torn append by
//! the start.

use std::cell::{Cell, RefCell};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use settings::live::Snapshot;
use zone_store::journal::held::Unread;

use crate::command::CommandError;
use crate::command::journal::updates::{ReadFor, Stop};

thread_local! {
    /// Set by a test to check the next generation of this thread against its files alone. A build
    /// before the replay of the check did that. So a test can build the state that such a build
    /// left for the start.
    pub(in crate::command) static FILES_ALONE: Cell<bool> = const { Cell::new(false) };
    /// Set by a test to make the next cut of a torn append by the start fail.
    pub(in crate::command) static FAIL_START_CUT: Cell<bool> = const { Cell::new(false) };
    /// Set by a test to make each read of a journal at a path that ends with this one fail for the
    /// memory of the process.
    pub(in crate::command) static NO_ROOM_FOR: RefCell<Option<PathBuf>> =
        const { RefCell::new(None) };
    /// Set by a test to make the next read of the chain of a zone from the ledger fail for this
    /// reader.
    pub(in crate::command) static NO_CHAIN_FOR: Cell<Option<ReadFor>> = const { Cell::new(None) };
}

/// The failure of the read of a chain for `reader`, where a test asked for it ([`NO_CHAIN_FOR`]).
pub(in crate::command) fn chain_read_fails(reader: ReadFor) -> Result<(), state::StoreError> {
    if NO_CHAIN_FOR.get() != Some(reader) {
        return Ok(());
    }
    NO_CHAIN_FOR.set(None);
    Err(state::StoreError::Failed {
        operation: "reading the journals of a zone",
        problem: String::from("a chain that does not read, for a test"),
    })
}

/// The failure of the read of the journal at `path`, where a test asked for it ([`NO_ROOM_FOR`]).
pub(in crate::command) fn journal_read_fails(path: &Path) -> Result<(), Unread> {
    let fails = NO_ROOM_FOR.with_borrow(|end| end.as_ref().is_some_and(|end| path.ends_with(end)));
    match fails {
        true => Err(Unread::NoRoom {
            path: path.to_path_buf(),
            length: u64::MAX,
        }),
        false => Ok(()),
    }
}

/// The generation `unserved` checked against its files under the config root `config` alone,
/// where a test asked for it ([`FILES_ALONE`]), which it spends.
pub(in crate::command) fn files_alone(
    config: &Path,
    unserved: &settings::Unserved,
) -> Option<Result<Snapshot, CommandError>> {
    if !FILES_ALONE.with(|files_alone| files_alone.replace(false)) {
        return None;
    }
    let checked = || -> Result<Snapshot, CommandError> {
        let zones = settings::zones::check(config, unserved.zones.clone())?;
        let snapshot = unserved.clone().serve(Arc::new(zones));
        settings::cross_file::check_zones(
            config,
            Some(&snapshot.node),
            &snapshot.server,
            &snapshot.zones,
            &snapshot.stubs,
        )?;
        Ok(snapshot)
    };
    Some(checked())
}

/// The failure of the cut of a torn append by the start, where a test asked for it
/// ([`FAIL_START_CUT`]).
pub(in crate::command) fn start_cut_fails() -> Result<(), Stop> {
    match FAIL_START_CUT.with(|fail| fail.replace(false)) {
        true => Err(Stop::Failed("a cut that fails, for a test".to_string())),
        false => Ok(()),
    }
}
