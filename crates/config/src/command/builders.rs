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

    /// Take a revision that holds a local root, which a manager refuses unless this turns it on.
    /// The server does not turn it on yet: it reads a local root and does not serve one. A test of
    /// this crate turns it on to make such a zone.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_local_roots(mut self) -> Self {
        self.takes.local_roots = true;
        self
    }

    /// Take a revision that holds a secondary catalog zone, which a manager refuses unless this
    /// turns it on. The server does not turn it on yet: it reads the kind and makes no member. A
    /// test of this crate turns it on to make such a zone.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_secondary_catalogs(self) -> Self {
        secondary_catalogs_for_tests(self)
    }
}

/// `manager`, made to take a revision that holds a secondary catalog zone, for a test of the
/// refresh task. A free function, so the manager keeps its count of public methods.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
#[must_use]
pub fn secondary_catalogs_for_tests(mut manager: ConfigManager) -> ConfigManager {
    manager.takes.secondary_catalogs = true;
    manager
}

/// A build without debug assertions holds no switch of a secondary catalog zone. A twin of its
/// name makes such a build fail to compile where the gate is lost.
#[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
#[allow(dead_code)]
fn secondary_catalogs_for_tests() {}

/// The kinds of zone that this build reads and does not serve yet, each of which a manager takes
/// only where a test turns it on: a revision with such a zone is refused otherwise.
#[derive(Debug, Default, Clone, Copy)]
pub(in crate::command) struct Unserved {
    /// Whether a revision can hold a local root ([`ConfigManager::with_local_roots`]).
    pub(in crate::command) local_roots: bool,
    /// Whether a revision can hold a secondary catalog zone
    /// ([`ConfigManager::with_secondary_catalogs`]).
    pub(in crate::command) secondary_catalogs: bool,
}
