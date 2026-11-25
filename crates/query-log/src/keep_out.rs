//! The hold that keeps a backup off the store of the query log, while a start moves a damaged file
//! aside and opens a new one in its place.
//!
//! A backup copies `telemetry.sqlite` beside the server, through its own connection, and holds the
//! lock of the state root that orders it against the prune of the journals. That lock is of the
//! crate `state`, which depends on this crate, so the server gives the hold through this trait, as a
//! call into a crate above is given at its seam.

use std::sync::Arc;

use super::mount::Asked;
use crate::error::StoreError;

/// A held hold: whatever keeps a backup out, until it drops.
pub type Hold = Box<dyn Send>;

/// What keeps a backup off the store while a start moves a damaged file aside.
pub trait KeepBackupsOut: Send + Sync {
    /// Take the hold with no wait. `Ok(None)` where a backup holds it now.
    ///
    /// # Errors
    ///
    /// The refusal of the lock where it could not be tried, such as a lock file that is missing.
    fn try_hold(&self) -> Result<Option<Hold>, StoreError>;
}

/// A closure that tries the hold, for a caller with no type of its own.
impl<F> KeepBackupsOut for F
where
    F: Fn() -> Result<Option<Hold>, StoreError> + Send + Sync,
{
    fn try_hold(&self) -> Result<Option<Hold>, StoreError> {
        self()
    }
}

/// The place of the store that the writer waits for, with the hold where the server gives one.
pub(crate) struct Placing {
    pub(crate) asked: Asked,
    pub(crate) keep_out: Option<Arc<dyn KeepBackupsOut>>,
}
