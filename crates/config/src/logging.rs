//! What the server logs and how it writes a line: `log_level` and `log_format` of `node.toml`
//! (`01-wire-format-and-transports/09-observability-skeleton.md`).
//!
//! The file names a level and a format. The syntax of `TADORU_LOG`, a level for each target, stays
//! with the environment variable, because a list of targets is a tool for a person who reads the
//! code, and the file is for the operator.

/// How much the server logs, for every target. The word of the file is the name of the variant in
/// lower case. A level orders by how much it shows: `Error` is the quietest and `Trace` the
/// loudest.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum LogLevel {
    Error,
    Warn,
    #[default]
    Info,
    Debug,
    Trace,
}

impl LogLevel {
    /// The word of the file, which is also a directive of `TADORU_LOG`.
    pub fn word(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
            Self::Trace => "trace",
        }
    }

    /// The level for a word of the file, or `None` where the word is not one. Upper case is not
    /// a word: the file has one spelling, as `acme_challenge` does.
    pub fn from_word(word: &str) -> Option<Self> {
        Some(match word {
            "error" => Self::Error,
            "warn" => Self::Warn,
            "info" => Self::Info,
            "debug" => Self::Debug,
            "trace" => Self::Trace,
            _ => return None,
        })
    }
}

/// How the server writes a log line.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum LogFormat {
    /// A line for a person: time, level, target, message and `name=value` fields.
    #[default]
    Text,
    /// One JSON object per line, with the fields of the event as keys beside the message.
    Json,
}

impl LogFormat {
    /// The word of the file.
    pub fn word(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Json => "json",
        }
    }

    /// The format for a word of the file, or `None` where the word is not one.
    pub fn from_word(word: &str) -> Option<Self> {
        match word {
            "text" => Some(Self::Text),
            "json" => Some(Self::Json),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The words of the file are the ones the manual lists, and each reads to its own value.
    #[test]
    fn the_words_are_the_ones_of_the_manual() {
        for (word, level) in [
            ("error", LogLevel::Error),
            ("warn", LogLevel::Warn),
            ("info", LogLevel::Info),
            ("debug", LogLevel::Debug),
            ("trace", LogLevel::Trace),
        ] {
            assert_eq!(LogLevel::from_word(word), Some(level));
            assert_eq!(level.word(), word);
        }
        for (word, format) in [("text", LogFormat::Text), ("json", LogFormat::Json)] {
            assert_eq!(LogFormat::from_word(word), Some(format));
            assert_eq!(format.word(), word);
        }
    }

    /// A level orders by how much it shows, which the log relies on to say a change before it
    /// takes effect when the new level is quieter.
    #[test]
    fn a_level_orders_by_how_much_it_shows() {
        assert!(LogLevel::Error < LogLevel::Warn && LogLevel::Warn < LogLevel::Info);
        assert!(LogLevel::Info < LogLevel::Debug && LogLevel::Debug < LogLevel::Trace);
    }

    /// A word has one spelling, and a list of targets is not a level.
    #[test]
    fn only_the_exact_words_read() {
        assert_eq!(LogLevel::from_word("INFO"), None);
        assert_eq!(LogLevel::from_word("info,resolver=debug"), None);
        assert_eq!(LogLevel::from_word(""), None);
        assert_eq!(LogFormat::from_word("JSON"), None);
        assert_eq!(LogFormat::from_word("pretty"), None);
    }
}
