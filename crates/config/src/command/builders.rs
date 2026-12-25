//! The builders of a [`ConfigManager`] that turn on what a caller hands in, beside those of
//! `command.rs`.

use std::sync::Arc;

use crate::command::{ConfigManager, KeyFileFault, KeyFiles};

impl ConfigManager {
    /// Read this gate before a new or changed negative trust anchor is written.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<tadoru_core::ClockGate>) -> Self {
        self.clock = Some(clock);
        self
    }
}

/// Give `manager` the key files of the signed zones: `open` opens them each time that a step needs
/// them. A start whose store did not lose the facts of the signing asks for none, so a server that
/// signs nothing opens nothing below `secrets/dnssec/`. A function, not a method, so the manager
/// keeps the count of its public methods.
#[must_use]
pub fn with_key_files(
    mut manager: ConfigManager,
    open: impl Fn() -> Result<Box<dyn KeyFiles>, KeyFileFault> + Send + Sync + 'static,
) -> ConfigManager {
    manager.key_files = Some(Box::new(open));
    manager
}
