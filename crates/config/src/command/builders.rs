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
        self.takes.secondaries = true;
        self
    }

    /// Take a revision that holds a catalog zone, which a manager refuses unless this turns it on.
    /// The server does not turn it on yet: it reads a catalog zone and does not serve one. A test
    /// of this crate turns it on to make such a zone.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_catalogs(mut self) -> Self {
        self.takes.catalogs = true;
        self
    }

    /// Take a revision that holds a local root, which a manager refuses unless this turns it on.
    /// The server does not turn it on yet: it reads a local root and does not serve one. A test of
    /// this crate turns it on to make such a zone.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_local_roots(mut self) -> Self {
        self.takes.local_roots = true;
        self
    }
}

/// The kinds of zone that this build reads and does not serve yet, each of which a manager takes
/// only where a test turns it on: a revision with such a zone is refused otherwise.
#[derive(Debug, Default, Clone, Copy)]
pub(in crate::command) struct Unserved {
    /// Whether a revision can hold a secondary zone ([`ConfigManager::with_secondaries`]).
    pub(in crate::command) secondaries: bool,
    /// Whether a revision can hold a catalog zone ([`ConfigManager::with_catalogs`]).
    pub(in crate::command) catalogs: bool,
    /// Whether a revision can hold a local root ([`ConfigManager::with_local_roots`]).
    pub(in crate::command) local_roots: bool,
}
