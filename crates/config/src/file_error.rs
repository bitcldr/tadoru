//! The error of a file of the server that does not read or does not write: the file, the setting or
//! the line where there is one, and what went wrong. The file of the zone clock and the file of a
//! stub zone give it, and it reads as the error of a configuration file does, so a person and a log
//! line see the same words wherever the file is.

use std::path::{Path, PathBuf};

/// A file of the server could not be read, read as what it must hold, or written.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub struct FileError {
    /// The file this is about.
    pub file: PathBuf,
    /// The part of the file, where the failure is about one value.
    pub setting: Option<String>,
    /// The line, where the failure came from a line of text.
    pub line: Option<usize>,
    pub problem: String,
}

impl FileError {
    /// The file is there and could not be read.
    pub fn unreadable(file: &Path, source: &std::io::Error) -> Self {
        Self {
            file: file.to_path_buf(),
            setting: None,
            line: None,
            problem: source.to_string(),
        }
    }

    /// The file reads, and what it holds is not what the server can use.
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

    /// This failure as a log line shows it: the file, the setting and the line, and never the text
    /// of the problem, which can quote what the file holds.
    #[must_use]
    pub fn logged(&self) -> Logged {
        let mut text = self.file.display().to_string();
        if let Some(setting) = &self.setting {
            text.push_str(&format!(", setting {setting}"));
        }
        if let Some(line) = self.line {
            text.push_str(&format!(", line {line}"));
        }
        if self.setting.is_none() && self.line.is_none() {
            text.push_str(": the file could not be used");
        } else {
            text.push_str(": refused");
        }
        Logged(text)
    }
}

impl std::fmt::Display for FileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.file.display())?;
        if let Some(setting) = &self.setting {
            write!(f, ", setting {setting}")?;
        }
        if let Some(line) = self.line {
            write!(f, ", line {line}")?;
        }
        write!(f, ": {}", self.problem)
    }
}

/// A refusal as a log line shows it: the file, the setting, the line and the token of the rule,
/// and never the text of the problem, which can quote a value that the server refused, such as a
/// string of the wrong type (task 8s, review LR-8S-001). The full text goes to the person who
/// asked: the answer of the API, and `tadoru config validate` or `tadoru config apply`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Logged(String);

impl Logged {
    /// A summary of the code's own words, with no outside text in it.
    #[must_use]
    pub fn new(text: impl Into<String>) -> Self {
        Self(text.into())
    }
}

impl std::fmt::Display for Logged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::ConfigError;

    /// A failure of a file of the server reads as the error of a configuration file with the same
    /// file, setting and problem did before it had a type of its own: in full for the person who
    /// asked, and with no problem text in the log. Breaks: the setting written after the problem;
    /// the log line given the problem.
    #[test]
    fn a_failure_reads_as_the_error_of_a_configuration_file() {
        let stub = Path::new("/var/lib/tadoru/zones/corp/stub.zone");
        let invalid = FileError::invalid(stub, "primaries", "names other primaries");
        assert_eq!(
            invalid.to_string(),
            "/var/lib/tadoru/zones/corp/stub.zone, setting primaries: names other primaries"
        );
        assert_eq!(
            invalid.logged().to_string(),
            "/var/lib/tadoru/zones/corp/stub.zone, setting primaries: refused"
        );
        let clock = Path::new("/var/lib/tadoru/aging.clock");
        let unwritable = FileError::unwritable(clock, &std::io::Error::other("the disk is full"));
        assert_eq!(
            unwritable.to_string(),
            "/var/lib/tadoru/aging.clock: the disk is full"
        );
        assert_eq!(
            unwritable.logged().to_string(),
            "/var/lib/tadoru/aging.clock: the file could not be used"
        );
        for error in [invalid, unwritable] {
            let config = ConfigError::of_file(error.clone());
            assert_eq!(config.to_string(), error.to_string());
            assert_eq!(config.logged(), error.logged());
            assert_eq!(
                (config.file, config.setting, config.line, config.problem),
                (error.file, error.setting, error.line, error.problem)
            );
            assert!(config.rule.is_none());
        }
    }
}
