//! A fixture of the tests: the file of the accounts of a build before they moved into the state
//! file. Only the tests of this crate and the feature `test-support` build it, with debug
//! assertions.

use std::path::Path;

use crate::error::StoreError;

/// Make `auth.sqlite` in `state_root`, the file of the accounts of a build before they moved into
/// the state file, with the steps of the part and no row: the file that `tadoru rewrite` still
/// takes with `--only auth`.
///
/// # Errors
///
/// The errors of the open.
pub fn older_accounts_file(state_root: &Path) -> Result<(), StoreError> {
    let path = state_root.join(super::FILE);
    drop(crate::open::open(
        &path,
        crate::open::Durability::Flush,
        super::MIGRATIONS,
    )?);
    Ok(())
}
