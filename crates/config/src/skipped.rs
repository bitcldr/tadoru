//! The rule of the names that the walk of the config root skips. The walk, the watcher, the
//! readers of a revision, the write path and the checks of one file all ask it.

use std::path::Path;

/// The name of the file that says where the roots are, at the top of the config root.
pub(crate) const BOOTSTRAP: &str = "bootstrap.toml";

/// Why the walk of the config root skips a path, where it does.
///
/// The walk, the watcher, the readers of a revision and the write path all ask [`skipped`], so a
/// command cannot write a file that the next read of the set drops.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Skipped {
    /// `bootstrap.toml` at the top of the config root, or a path inside a directory of that name.
    Bootstrap,
    /// A name that starts with this entry of [`SKIPPED_STARTS`].
    Starts(&'static str),
    /// A name that ends with this entry of [`SKIPPED_ENDS`].
    Ends(&'static str),
}

impl std::fmt::Display for Skipped {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Bootstrap => write!(
                out,
                "is {} or a path inside it, and that file says where the roots are and is no \
                 file of a revision",
                BOOTSTRAP
            ),
            Self::Starts(start) => write!(out, "has a name that starts with `{start}`"),
            Self::Ends(end) => write!(out, "has a name that ends with `{end}`"),
        }
    }
}

/// Why the walk of the config root skips `path`, a path from the config root, or `None` where the
/// walk reads it.
///
/// Anything beginning with a dot, which covers `.swp` files and `.#lock` links, plus the tilde
/// files editors leave and the temporary names this server's own atomic write uses.
pub(crate) fn skipped(path: &Path) -> Option<Skipped> {
    // `bootstrap.toml` says where everything lives and nothing else. It is root-owned and read-only
    // to the service account, so it is not a file this server writes: outside the generation model,
    // no revision carries it, and a rollback or a restore cannot move the roots underneath a
    // running server. Found by review. The first component, and not the whole path: the walk skips
    // a top-level entry of that name before it looks inside, so `bootstrap.toml/x` is skipped too.
    let mut components = path.components();
    if components.next().map(|first| first.as_os_str()) == Some(std::ffi::OsStr::new(BOOTSTRAP)) {
        return Some(Skipped::Bootstrap);
    }
    path.components()
        .find_map(|component| skipped_name(component.as_os_str()))
}

/// Why one name is something an editor left behind, or `None` where it is not.
///
/// [`skipped`] takes a path from the config root, and this takes one name. A caller walking a
/// directory has the name and not the path, and the whole path is what the `bootstrap.toml` rule
/// above needs: that rule is about the top of the config root, so a zone directory holding a file
/// of that name must not skip it. Review found the two disagreeing.
pub(crate) fn skipped_name(name: &std::ffi::OsStr) -> Option<Skipped> {
    let name = name.to_string_lossy();
    SKIPPED_STARTS
        .iter()
        .find(|start| name.starts_with(*start))
        .map(|start| Skipped::Starts(start))
        .or_else(|| {
            SKIPPED_ENDS
                .iter()
                .find(|end| name.ends_with(*end))
                .map(|end| Skipped::Ends(end))
        })
}

/// How the name of a file an editor has not finished starts.
///
/// Two lists rather than a chain of calls, because `manual/server/zones.md` publishes this rule to
/// whoever writes a zone, and a test in [`crate::zones`] holds the page to these two names.
/// Review asked for it: the page promised a skip that nothing held the code to.
pub(crate) const SKIPPED_STARTS: [&str; 1] = ["."];

/// How the name of a file an editor left behind ends. Published the same way.
pub(crate) const SKIPPED_ENDS: [&str; 2] = ["~", ".tmp"];

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
