//! The hooks of the replay of the journals: the check of a generation against its files alone,
//! which a build before the replay of the check made, and the fault of the cut of a torn append by
//! the start.

use std::cell::Cell;
use std::path::Path;
use std::sync::Arc;

use settings::live::Snapshot;

use crate::command::CommandError;
use crate::command::journal::updates::Stop;

thread_local! {
    /// Set by a test to check the next generation of this thread against its files alone. A build
    /// before the replay of the check did that. So a test can build the state that such a build
    /// left for the start.
    pub(in crate::command) static FILES_ALONE: Cell<bool> = const { Cell::new(false) };
    /// Set by a test to make the next cut of a torn append by the start fail.
    pub(in crate::command) static FAIL_START_CUT: Cell<bool> = const { Cell::new(false) };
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
