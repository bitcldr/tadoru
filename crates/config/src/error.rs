//! What can go wrong reading or writing configuration.
//!
//! An error carries the file, and the setting or the line when there is one. A
//! validation failure has a setting and no line; a parse failure has a line and
//! often no setting. Both are useful and neither is the other, so the type
//! carries both rather than flattening them into a string.

use std::path::{Path, PathBuf};

/// A configuration file could not be read, parsed, validated or written.
#[derive(Debug, thiserror::Error)]
pub struct ConfigError {
    /// The file this is about.
    pub file: PathBuf,
    /// The setting, as a dotted path, when the failure is about one value.
    pub setting: Option<String>,
    /// The line, when the failure came from parsing rather than from
    /// validating.
    pub line: Option<usize>,
    pub problem: String,
}

impl ConfigError {
    /// The file is there and could not be read: a permission, a directory
    /// where a file belongs, a device that is gone.
    pub fn unreadable(file: &Path, source: &std::io::Error) -> Self {
        Self {
            file: file.to_path_buf(),
            setting: None,
            line: None,
            problem: source.to_string(),
        }
    }

    /// The text is not TOML. The line comes from the parser when it has one,
    /// because "line 7" is the whole of what a person needs to fix it.
    pub fn unparsable(file: &Path, source: &toml::de::Error) -> Self {
        Self {
            file: file.to_path_buf(),
            setting: None,
            line: source.span().map(|span| span.start),
            problem: source.message().to_string(),
        }
    }

    /// A value the file can express and the server cannot use.
    pub fn invalid(file: &Path, setting: &str, problem: impl Into<String>) -> Self {
        Self {
            file: file.to_path_buf(),
            setting: Some(setting.to_string()),
            line: None,
            problem: problem.into(),
        }
    }

    /// A write did not happen.
    pub fn unwritable(file: &Path, source: &std::io::Error) -> Self {
        Self {
            file: file.to_path_buf(),
            setting: None,
            line: None,
            problem: source.to_string(),
        }
    }
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.file.display())?;
        if let Some(setting) = &self.setting {
            write!(f, ", setting {setting}")?;
        }
        if let Some(line) = self.line {
            write!(f, ", at byte {line}")?;
        }
        write!(f, ": {}", self.problem)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// The message is what somebody reads at three in the morning, so it names
    /// the file first and says the problem last.
    #[test]
    fn the_message_names_the_file_and_the_setting() {
        let error = ConfigError::invalid(
            Path::new("/etc/ariadne/server.toml"),
            "cache.bytes",
            "must be at least 32768",
        );
        let text = error.to_string();
        assert!(text.contains("/etc/ariadne/server.toml"), "{text}");
        assert!(text.contains("cache.bytes"), "{text}");
        assert!(text.contains("at least 32768"), "{text}");
    }

    #[test]
    fn a_parse_error_carries_the_place_and_no_setting() {
        let source = toml::from_str::<toml::Value>("a = = 1").expect_err("not TOML");
        let error = ConfigError::unparsable(Path::new("server.toml"), &source);
        assert!(error.setting.is_none());
        assert!(error.line.is_some(), "the parser gave no place");
    }
}
