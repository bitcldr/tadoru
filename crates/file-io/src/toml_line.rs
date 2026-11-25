//! The line where a file of TOML stopped reading.
//!
//! The parser gives a byte offset, and a person counts lines, so both a refusal of a configuration
//! file and a log line about a file of the state root name the line of the offset.

/// Which line an offset falls on, counting from one.
///
/// Counting line breaks before the offset. `char_indices` is not needed: a byte
/// offset inside a multi-byte character still lands after the same number of
/// line breaks, so the count is right whatever the text holds.
#[must_use]
pub fn line_at(text: &str, offset: usize) -> usize {
    let upto = text.get(..offset).unwrap_or(text);
    upto.bytes().filter(|byte| *byte == b'\n').count() + 1
}

/// Where a file of TOML stopped reading, as a log line shows it: its line, from the span of the
/// error, and never the text of the parser, which can quote a value of the file, such as a string
/// of the wrong type. A file of the state root that another crate reads uses it too.
#[must_use]
pub fn unread_at(text: &str, error: &toml::de::Error) -> String {
    match error.span() {
        Some(span) => format!("line {} does not read", line_at(text, span.start)),
        None => String::from("a value does not read"),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// A failed read of TOML names its line and not the text of the parser, which quotes the string
    /// of the wrong type here. Break: the message of the parser kept.
    #[test]
    fn a_failed_read_names_its_line_alone() {
        let text = "on = true\nagreed = \"hunter2\"\n";
        let error = toml::from_str::<std::collections::BTreeMap<String, bool>>(text).unwrap_err();
        assert!(error.message().contains("hunter2"), "{error}");
        assert_eq!(unread_at(text, &error), "line 2 does not read");
        let broken = "a = [\n";
        let error = toml::from_str::<toml::Value>(broken).unwrap_err();
        assert!(unread_at(broken, &error).ends_with("does not read"));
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
