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

    /// Take a revision that holds a secondary zone, which a manager refuses unless this turns it
    /// on. The server does not turn it on yet: it reads a secondary and does not serve one. A test
    /// of this crate turns it on to make such a zone.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_secondaries(mut self) -> Self {
        self.takes_secondaries = true;
        self
    }
}
