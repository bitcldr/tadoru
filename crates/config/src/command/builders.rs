//! The builders of a [`ConfigManager`] that turn on what a caller hands in, beside those of
//! `command.rs`.

use std::sync::Arc;

use crate::command::ConfigManager;

impl ConfigManager {
    /// Read this gate before a new or changed negative trust anchor is written.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<tadoru_core::ClockGate>) -> Self {
        self.clock = Some(clock);
        self
    }
}
