//! The files of settings that a route reads and writes whole: `server.toml`, `node.toml`,
//! `blocking.toml` and `clients.toml`.
//!
//! The shared functions of those routes take a [`SettingsFile`], not a path. So the path of each
//! payload comes from the file that the route serves, and never from the body or the URL. A route
//! of another file, such as a zone, builds its payload itself.

/// A file of settings that a route of the API reads and writes whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SettingsFile {
    Server,
    Node,
    Blocking,
    Clients,
    SignIn,
}

impl SettingsFile {
    /// The path of the file in the configuration, such as `blocking.toml`.
    pub(crate) const fn path(self) -> &'static str {
        match self {
            Self::Server => settings::server::FILE,
            Self::Node => settings::node::FILE,
            Self::Blocking => settings::blocking::FILE,
            Self::Clients => settings::clients::FILE,
            Self::SignIn => settings::sign_in::FILE,
        }
    }

    /// Whether a generation can lack the file. An absent `blocking.toml`, `clients.toml` or `sign-in.toml` holds
    /// every default, so the text read of it answers empty
    /// text. `validate` refuses a generation without `server.toml` or `node.toml`.
    pub(crate) const fn optional(self) -> bool {
        matches!(self, Self::Blocking | Self::Clients | Self::SignIn)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "settings_file/tests.rs"]
mod tests;
