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
    /// The rule of a zone that the refusal breaks, where it has a name of its own, so a client
    /// tells it from the other refusals of the same setting. `None` for every other refusal.
    pub rule: Option<Rule>,
}

/// A rule whose refusal a client tells apart by its name, as the API gives it in the type of its
/// problem (ADR-334 point 2, decision 388).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rule {
    /// `record_expiry` turned on where the zone at its head holds an expiry time at or before now.
    ExpiryPastOn,
    /// `record_expiry` turned off while the zone at its head holds an expiry time.
    ExpiryHeld,
    /// The files of a zone leave no NS record of the apex without an expiry time (ADR-334 point
    /// 5), the refusal of [`zone::ZoneError::ApexNsExpiry`].
    ApexNsExpiry,
}

impl Rule {
    /// The name of the rule, as the type of a problem of the API ends.
    pub const fn token(self) -> &'static str {
        match self {
            Self::ExpiryPastOn => "expiry-past-on",
            Self::ExpiryHeld => "expiry-held",
            Self::ApexNsExpiry => "apex-ns-expiry",
        }
    }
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
            rule: None,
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
            rule: None,
        }
    }

    /// A value the file can express and the server cannot use.
    pub fn invalid(file: &Path, setting: &str, problem: impl Into<String>) -> Self {
        Self {
            file: file.to_path_buf(),
            setting: Some(setting.to_string()),
            line: None,
            problem: problem.into(),
            rule: None,
        }
    }

    /// This refusal, as one of the rule `rule`.
    pub fn with_rule(self, rule: Rule) -> Self {
        Self {
            rule: Some(rule),
            ..self
        }
    }

    /// A write did not happen.
    pub fn unwritable(file: &Path, source: &std::io::Error) -> Self {
        Self {
            file: file.to_path_buf(),
            setting: None,
            line: None,
            problem: source.to_string(),
            rule: None,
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

/// Where a file of TOML stopped reading, as a log line shows it: its line, from the span of the
/// error, and never the text of the parser, which can quote a value of the file, such as a string
/// of the wrong type (task 8s, review LR-8S-006). A file of the state root that another crate reads
/// uses it too.
#[must_use]
pub fn unread_at(text: &str, error: &toml::de::Error) -> String {
    match error.span() {
        Some(span) => format!("line {} does not read", line_at(text, span.start)),
        None => String::from("a value does not read"),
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

impl ConfigError {
    /// This refusal as a log line shows it.
    #[must_use]
    pub fn logged(&self) -> Logged {
        let mut text = self.file.display().to_string();
        if let Some(setting) = &self.setting {
            text.push_str(&format!(", setting {setting}"));
        }
        if let Some(line) = self.line {
            text.push_str(&format!(", line {line}"));
        }
        match self.rule {
            Some(rule) => text.push_str(&format!(": refused by the rule {}", rule.token())),
            None if self.setting.is_none() && self.line.is_none() => {
                text.push_str(": the file could not be used");
            }
            None => text.push_str(": refused"),
        }
        Logged(text)
    }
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

    /// The summary of a refusal names the file, the setting, the line and the rule, and never the
    /// text of the problem, which quotes the value here (task 8s, review LR-8S-001). An error that
    /// names no setting, no line and no rule says that the file could not be used. Break: the
    /// problem added to the summary.
    #[test]
    fn the_summary_of_a_refusal_quotes_no_value() {
        let file = Path::new("/etc/tadoru/node.toml");
        let invalid = ConfigError::invalid(file, "log_level", "\"hunter2\" is not a level");
        assert_eq!(
            invalid.logged().to_string(),
            "/etc/tadoru/node.toml, setting log_level: refused"
        );
        let ruled =
            ConfigError::invalid(file, "record_expiry", "hunter2").with_rule(Rule::ExpiryHeld);
        assert_eq!(
            ruled.logged().to_string(),
            "/etc/tadoru/node.toml, setting record_expiry: refused by the rule expiry-held"
        );
        let text = "log_level = \"info\"\nacme_terms_agreed = \"hunter2\"\n";
        let typed = toml::from_str::<crate::raw::Node>(text).unwrap_err();
        let unparsable = ConfigError::unparsable(file, &typed, text);
        // The text of the refusal quotes the value, so a log line of it would show it.
        assert!(unparsable.to_string().contains("hunter2"), "{unparsable}");
        assert!(!unparsable.logged().to_string().contains("hunter2"));
        assert!(
            unparsable
                .logged()
                .to_string()
                .starts_with("/etc/tadoru/node.toml, line ")
        );
        let unreadable = ConfigError::unreadable(file, &std::io::Error::other("hunter2"));
        assert_eq!(
            unreadable.logged().to_string(),
            "/etc/tadoru/node.toml: the file could not be used"
        );
    }

    /// A failed read of TOML names its line and not the text of the parser, which quotes the
    /// string of the wrong type here (review LR-8S-006). Break: the message of the parser kept.
    #[test]
    fn a_failed_read_names_its_line_alone() {
        let text = "log_level = \"info\"\nacme_terms_agreed = \"hunter2\"\n";
        let error = toml::from_str::<crate::raw::Node>(text).unwrap_err();
        assert!(error.message().contains("hunter2"), "{error}");
        assert_eq!(unread_at(text, &error), "line 2 does not read");
        let broken = "a = [\n";
        let error = toml::from_str::<toml::Value>(broken).unwrap_err();
        assert!(unread_at(broken, &error).ends_with("does not read"));
    }

    /// The message is what somebody reads at three in the morning, so it names
    /// the file first and says the problem last.
    #[test]
    fn the_message_names_the_file_and_the_setting() {
        let error = ConfigError::invalid(
            Path::new("/etc/tadoru/server.toml"),
            "cache.bytes",
            "must be at least 32768",
        );
        let text = error.to_string();
        assert!(text.contains("/etc/tadoru/server.toml"), "{text}");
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

    /// The lines of the Rust source `text`, from 1, where a string holds a run of two spaces or
    /// more between two characters that are neither a space nor its quote. A string carries over
    /// lines, so a line that `\` continues is read as part of the string. A raw string and a char
    /// literal are passed over, and so is a comment. A run at the start of a line passes, and so does
    /// every run of a string that holds `\n`: that string is a text of several lines, such as TOML
    /// or a zone file, whose columns line up on purpose. A message holds no `\n`.
    fn spaced_lines(text: &str) -> Vec<usize> {
        enum At {
            Code,
            Text,
            Raw(usize),
        }
        let bytes = text.as_bytes();
        let ident = |at: usize| {
            at.checked_sub(1)
                .and_then(|before| bytes.get(before))
                .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
        };
        let mut at = At::Code;
        let (mut line, mut i) = (1, 0);
        let mut found = Vec::new();
        // The runs of the string being read, and whether it holds `\n`.
        let mut runs: Vec<usize> = Vec::new();
        let mut lines_of_text = false;
        while let Some(&byte) = bytes.get(i) {
            if byte == b'\n' {
                line += 1;
                i += 1;
                continue;
            }
            match at {
                At::Code if bytes[i..].starts_with(b"//") => {
                    while bytes.get(i).is_some_and(|byte| *byte != b'\n') {
                        i += 1;
                    }
                    continue;
                }
                At::Code if byte == b'\'' => {
                    // A char literal such as '"' or '\'', or else a lifetime.
                    i += match (bytes.get(i + 1), bytes.get(i + 2)) {
                        (Some(b'\\'), _) => bytes[i + 3..]
                            .iter()
                            .position(|byte| *byte == b'\'')
                            .map_or(1, |end| end + 4),
                        (_, Some(b'\'')) => 3,
                        _ => 1,
                    };
                    continue;
                }
                At::Code
                    if byte == b'r'
                        && matches!(bytes.get(i + 1), Some(b'"' | b'#'))
                        && (!ident(i) || (bytes[i - 1] == b'b' && !ident(i - 1))) =>
                {
                    let hashes = bytes[i + 1..]
                        .iter()
                        .take_while(|byte| **byte == b'#')
                        .count();
                    if bytes.get(i + 1 + hashes) == Some(&b'"') {
                        at = At::Raw(hashes);
                        i += hashes + 2;
                    } else {
                        i += 1;
                    }
                    continue;
                }
                At::Code => {
                    if byte == b'"' {
                        at = At::Text;
                        runs.clear();
                        lines_of_text = false;
                    }
                }
                At::Raw(hashes) => {
                    let closes = byte == b'"'
                        && bytes[i + 1..]
                            .iter()
                            .take(hashes)
                            .filter(|b| **b == b'#')
                            .count()
                            == hashes;
                    if closes {
                        at = At::Code;
                        i += hashes + 1;
                        continue;
                    }
                }
                At::Text => match byte {
                    b'\\' => {
                        match bytes.get(i + 1) {
                            Some(b'\n') => line += 1,
                            Some(b'n') => lines_of_text = true,
                            _ => {}
                        }
                        i += 2;
                        continue;
                    }
                    b'"' => {
                        at = At::Code;
                        if !lines_of_text {
                            found.append(&mut runs);
                        }
                    }
                    b' ' if bytes.get(i + 1) == Some(&b' ') => {
                        let before = i.checked_sub(1).map_or(b'\n', |before| bytes[before]);
                        let mut end = i;
                        while bytes.get(end) == Some(&b' ') {
                            end += 1;
                        }
                        let after = bytes.get(end).copied().unwrap_or(b'"');
                        if !matches!(before, b' ' | b'"' | b'\n') && after != b'"' {
                            runs.push(line);
                        }
                        i = end;
                        continue;
                    }
                    _ => {}
                },
            }
            i += 1;
        }
        found.dedup();
        found
    }

    /// The scan finds a run in a string of one line and in the second line of a string that `\`
    /// continues. It passes the indent at the start of a line, a text of several lines whose columns
    /// line up, a run next to a quote, a raw string, a char literal of a quote, and a comment that
    /// holds quotes.
    #[test]
    fn the_scan_finds_a_run_of_spaces_and_passes_the_rest() {
        let bad = "fn a() {\n    let x = \"one  two\";\n    let y = \"three \\\n             four  five\";\n}\n";
        assert_eq!(spaced_lines(bad), [2, 4]);
        let good = [
            "let a = \"one \\\n         two\";\n",
            "let b = \"[\\n  \\\"x\\\"]\";\n",
            "let z = \"$TTL 300\\n\\\n         @  IN SOA ns admin 1 2 3 4 5\\n\";\n",
            "let c = '\"';  // a  \"quote\"  here\n",
            "let d = r#\"a  \"b\"  c\"#;\n",
            "let e = \"  lead\";\nlet f = \"trail  \";\n",
            "let g = '\\'';  let h = \"ok\";\n",
            "fn i<'a>(j: &'a str) -> &'a str { j }\n",
        ];
        for text in good {
            assert_eq!(spaced_lines(text), Vec::<usize>::new(), "{text}");
        }
    }

    /// No string of this crate holds a run of spaces between two words. A message split over lines
    /// ends each line with `\` so the next line's indent goes, and a script that lost those
    /// backslashes joined four refusals with 13 to 21 spaces in them. Review found them.
    #[test]
    fn no_string_holds_a_run_of_spaces() {
        fn files(dir: &Path, into: &mut Vec<std::path::PathBuf>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    files(&path, into);
                } else if path.extension().is_some_and(|ext| ext == "rs") {
                    into.push(path);
                }
            }
        }
        let mut sources = Vec::new();
        files(
            &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
            &mut sources,
        );
        assert!(sources.len() > 10, "the scan found the sources");
        let found: Vec<String> = sources
            .iter()
            .flat_map(|path| {
                let text = std::fs::read_to_string(path).unwrap();
                spaced_lines(&text)
                    .into_iter()
                    .map(move |line| format!("{}:{line}", path.display()))
            })
            .collect();
        assert!(found.is_empty(), "a run of spaces in a string: {found:?}");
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
