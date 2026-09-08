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
    ///
    /// `text` is the input that failed, and it is needed rather than convenient.
    /// The parser reports a **byte offset**, and a person counts lines. The two
    /// are the same number only in a file with no line breaks, so the offset is
    /// converted here rather than printed under a field called `line`.
    pub fn unparsable(file: &Path, source: &toml::de::Error, text: &str) -> Self {
        Self {
            file: file.to_path_buf(),
            setting: None,
            line: source.span().map(|span| line_at(text, span.start)),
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

/// Which line an offset falls on, counting from one.
///
/// Counting line breaks before the offset. `char_indices` is not needed: a byte
/// offset inside a multi-byte character still lands after the same number of
/// line breaks, so the count is right whatever the text holds.
fn line_at(text: &str, offset: usize) -> usize {
    let upto = text.get(..offset).unwrap_or(text);
    upto.bytes().filter(|byte| *byte == b'\n').count() + 1
}

impl std::fmt::Display for ConfigError {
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
        let text = "a = = 1";
        let source = toml::from_str::<toml::Value>(text).expect_err("not TOML");
        let error = ConfigError::unparsable(Path::new("server.toml"), &source, text);
        assert!(error.setting.is_none());
        assert_eq!(error.line, Some(1));
    }

    /// The parser counts bytes and a person counts lines. A file with anything
    /// above them is where the two stop agreeing, so the test puts some there.
    #[test]
    fn the_line_is_a_line_and_not_a_byte_offset() {
        let text = "# a comment with an em dash \u{2014} and more\n\
                    # another line, also not ASCII: \u{e9}\u{e9}\u{e9}\n\
                    a = = 1\n";
        let source = toml::from_str::<toml::Value>(text).expect_err("not TOML");
        let error = ConfigError::unparsable(Path::new("server.toml"), &source, text);

        assert_eq!(error.line, Some(3), "the offset was printed as a line");
        assert!(error.to_string().contains("line 3"), "{error}");
    }

    #[test]
    fn an_offset_on_the_first_line_is_line_one() {
        assert_eq!(line_at("a = 1", 0), 1);
        assert_eq!(line_at("a = 1", 4), 1);
        assert_eq!(line_at("a\nb\nc", 4), 3);
        // Past the end rather than panicking: an offset is not to be trusted.
        assert_eq!(line_at("a\nb", 99), 2);
    }
}
