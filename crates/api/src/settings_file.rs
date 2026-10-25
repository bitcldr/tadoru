//! The files of settings that a route reads and writes whole: `server.toml`, `node.toml`,
//! `blocking.toml` and `clients.toml` (`10-web-console/05-blocking-and-clients.md`).
//!
//! The shared functions of those routes take a [`SettingsFile`], not a path. So the path of each
//! payload comes from the file that the route serves, and never from the body or the URL. A route
//! of another file, such as a zone, builds its payload itself.

/// A file of settings that a route of the API reads and writes whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SettingsFile {
    Server,
    Node,
    // The routes of the two files come in the next tasks of `05-blocking-and-clients.md`. Until
    // then only the tests make them.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "the routes of the file come next")
    )]
    Blocking,
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "the routes of the file come next")
    )]
    Clients,
}

impl SettingsFile {
    /// The path of the file in the configuration, such as `blocking.toml`.
    pub(crate) const fn path(self) -> &'static str {
        match self {
            Self::Server => config::server::FILE,
            Self::Node => config::node::FILE,
            Self::Blocking => config::blocking::FILE,
            Self::Clients => config::clients::FILE,
        }
    }

    /// Whether a generation can lack the file. An absent `blocking.toml` or `clients.toml` holds
    /// every default (`00-project/05-storage-layout.md`), so the text read of it answers empty
    /// text. `validate` refuses a generation without `server.toml` or `node.toml`.
    pub(crate) const fn optional(self) -> bool {
        matches!(self, Self::Blocking | Self::Clients)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "settings_file/tests.rs"]
mod tests;
