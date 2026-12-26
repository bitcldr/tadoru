//! What can go wrong reading or writing configuration.
//!
//! An error carries the file, and the setting or the line when there is one. A
//! validation failure has a setting and no line; a parse failure has a line and
//! often no setting. Both are useful and neither is the other, so the type
//! carries both rather than flattening them into a string.

use std::path::{Path, PathBuf};

use file_io::toml_line::line_at;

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
    /// What the words of `problem` come from, so an interface knows who can read them.
    pub reads: Reads,
}

/// The parts of the configuration that the words of a refusal come from. An account that cannot view
/// one of them gets fixed words in place of the refusal.
///
/// Each constructor gives [`Reads::Unknown`], and the few places that read a known part alone say so
/// ([`ConfigError::from_its_file`], [`ConfigError::from_the_groups`]). So a rule that nobody marked keeps its
/// words from an account that cannot view everything, and never the other way round.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Reads {
    /// Nobody said, so any part can be in the words.
    #[default]
    Unknown,
    /// The part that `file` belongs to: one zone, or the section of the file.
    File,
    /// The rule between the groups of `clients.toml` and `blocking.toml`: those two files.
    Groups,
}

/// A rule whose refusal a client tells apart by its name, as the API gives it in the type of its
/// problem.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rule {
    /// `record_expiry` turned on where the zone at its head holds an expiry time at or before now.
    ExpiryPastOn,
    /// `record_expiry` turned off while the zone at its head holds an expiry time.
    ExpiryHeld,
    /// The files of a zone leave no NS record of the apex without an expiry time, the refusal of
    /// [`zone::ZoneError::ApexNsExpiry`].
    ApexNsExpiry,
    /// A convert to the kind and the source that the zone has already.
    SameKind,
    /// A convert that meets a trace of a journal, or a look for one that failed: under the id that
    /// the zone keeps, or under the new id.
    ZoneJournal,
    /// A convert of a zone whose kind takes none, or of a secondary that a catalog lists into a
    /// stub. The API answers it with `409`.
    ZoneKind,
    /// A convert of a secondary that holds no copy into a primary, which has no records to take.
    /// The API answers it with `409`.
    ZoneUnloaded,
    /// A convert of a secondary with a signed copy into a primary, which would have no signature. The
    /// API answers it with `409`.
    ZoneSigned,
}

impl Rule {
    /// The name of the rule, as the type of a problem of the API ends.
    pub const fn token(self) -> &'static str {
        match self {
            Self::ExpiryPastOn => "expiry-past-on",
            Self::ExpiryHeld => "expiry-held",
            Self::ApexNsExpiry => "apex-ns-expiry",
            Self::SameKind => "same-kind",
            Self::ZoneJournal => "zone-journal",
            Self::ZoneKind => "zone-kind",
            Self::ZoneUnloaded => "zone-unloaded",
            Self::ZoneSigned => "zone-signed",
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
            reads: Reads::Unknown,
        }
    }

    /// The text is not TOML. The line comes from the parser when it has one,
    /// because "line 7" is the whole of what a person needs to fix it.
    ///
    /// `text` is the input that failed, and it is needed rather than convenient.
    /// The parser reports a **byte offset**, and a person counts lines. The two
    /// are the same number only in a file with no line breaks, so the offset is
    /// converted here rather than printed under a field called `line`.
    ///
    /// The setting is the key whose value holds the span of the error, such as `max_retries`,
    /// `zones.default_ttl` or `source[2].min_rules`. A text that is not TOML at all, an error with
    /// no span and a span outside any value name none. A key that the type does not know has the
    /// key itself for its span, and that key is text of the request, so the refusal names its
    /// table, such as `zones`, and never the key.
    ///
    /// A place of a setting of transfers over TLS gets the fixed words of
    /// [`crate::xot_input::WORDS`], since the words of the parser repeat the value. A table whose
    /// header holds the span, such as `[zones.transfer.allow]` where a list of tables belongs,
    /// names that place where no key does.
    ///
    /// Every other decode error, of a text that is TOML and does not decode as the file, gets the
    /// fixed words of [`crate::decode_words::words`]: the kind of the fault, never the value. The
    /// words of a text that is not TOML are the parser's, which the parser wrote and which repeat no
    /// part of the text. A whole number past what 64 bits hold is TOML and a fault of the decode:
    /// the reader of the places refuses it, so such a file names no setting, and its words are
    /// still the fixed words of a decode.
    pub fn unparsable(file: &Path, source: &toml::de::Error, text: &str) -> Self {
        let setting = source
            .span()
            .and_then(|span| setting_at(text, &span).or_else(|| xot_table_at(text, &span)));
        // The parse of the same parser alone, with no decode of any value: where it takes the text,
        // the error is one of the decode. A read into `toml::Table` decodes each number as well,
        // so a number past 64 bits would pass the words of serde, and the value with them.
        let decode = toml::de::DeTable::parse(text).is_ok();
        let problem = match (
            setting.as_deref().is_some_and(crate::xot_input::at_place),
            decode,
        ) {
            (true, _) => crate::xot_input::WORDS.to_owned(),
            (false, true) => crate::decode_words::words(source.message()),
            (false, false) => source.message().to_string(),
        };
        Self {
            file: file.to_path_buf(),
            setting,
            line: source.span().map(|span| line_at(text, span.start)),
            problem,
            rule: None,
            reads: Reads::Unknown,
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
            reads: Reads::Unknown,
        }
    }

    /// This refusal, as one of the rule `rule`.
    pub fn with_rule(self, rule: Rule) -> Self {
        Self {
            rule: Some(rule),
            ..self
        }
    }

    /// This refusal, whose words come from the part of its file alone. Only for a read that had nothing
    /// else at hand.
    pub fn from_its_file(self) -> Self {
        Self {
            reads: Reads::File,
            ..self
        }
    }

    /// This refusal, whose words come from `clients.toml` and `blocking.toml` alone.
    pub fn from_the_groups(self) -> Self {
        Self {
            reads: Reads::Groups,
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
            reads: Reads::Unknown,
        }
    }
}

/// The path of the key of `text` whose value holds `span`, or the path of the table that holds the
/// key at `span`, or `None`. See [`ConfigError::unparsable`].
fn setting_at(text: &str, span: &std::ops::Range<usize>) -> Option<String> {
    let document = crate::toml_text::spanned(text).ok()?;
    let path = find_in_table(document.as_table(), "", span)?;
    (!path.is_empty()).then_some(path)
}

/// The path of the deepest table of `text` whose header meets `span`, where it is a place of a
/// setting of transfers over TLS, or `None`. An entry of an array of tables takes `[i]`, and a key
/// that is not bare stops the walk, as in [`find_in_table`].
fn xot_table_at(text: &str, span: &std::ops::Range<usize>) -> Option<String> {
    fn header_in(
        table: &toml_edit::Table,
        at: &str,
        span: &std::ops::Range<usize>,
    ) -> Option<String> {
        let meets = |table: &toml_edit::Table| {
            table.span().is_some_and(|header| {
                header.start < span.end.max(span.start + 1) && span.start < header.end
            })
        };
        let below = |table: &toml_edit::Table, here: String| {
            header_in(table, &here, span).or_else(|| meets(table).then_some(here))
        };
        table
            .iter()
            .filter(|(key, _)| bare(key))
            .find_map(|(key, item)| {
                let here = match at.is_empty() {
                    true => key.to_owned(),
                    false => format!("{at}.{key}"),
                };
                match item {
                    toml_edit::Item::Table(inner) => below(inner, here),
                    toml_edit::Item::ArrayOfTables(tables) => tables
                        .iter()
                        .enumerate()
                        .find_map(|(index, inner)| below(inner, format!("{here}[{index}]"))),
                    _ => None,
                }
            })
    }
    let document = crate::toml_text::spanned(text).ok()?;
    header_in(document.as_table(), "", span).filter(|path| crate::xot_input::at_place(path))
}

/// Whether `outer` holds `inner`.
fn holds(outer: Option<std::ops::Range<usize>>, inner: &std::ops::Range<usize>) -> bool {
    outer.is_some_and(|outer| outer.start <= inner.start && inner.end <= outer.end)
}

/// A key that is written bare, as every key of a type of the configuration is. Another key is text
/// of the request, so a path stops before it.
fn bare(key: &str) -> bool {
    !key.is_empty()
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

/// The path at `span` in `table`, which is at `at` (empty for the file), or `None` where the span
/// is in none of its entries. Entries come first, so the deepest key wins. A key at `span` that no
/// entry below holds is an unknown key, and gives `at`.
fn find_in_table(
    table: &toml_edit::Table,
    at: &str,
    span: &std::ops::Range<usize>,
) -> Option<String> {
    let join = |key: &str| match at.is_empty() {
        true => key.to_owned(),
        false => format!("{at}.{key}"),
    };
    for (key, item) in table.iter() {
        if !bare(key) {
            continue;
        }
        if let Some(found) = find_in_item(item, &join(key), span) {
            return Some(found);
        }
    }
    for (key, _) in table.iter() {
        if holds(table.key(key).and_then(toml_edit::Key::span), span) {
            return Some(at.to_owned());
        }
    }
    None
}

/// The path at `span` in `item`, which is at `at`: `at` itself where `item` is a value that holds
/// the span and none of its parts does.
fn find_in_item(item: &toml_edit::Item, at: &str, span: &std::ops::Range<usize>) -> Option<String> {
    match item {
        toml_edit::Item::Table(table) => find_in_table(table, at, span),
        toml_edit::Item::ArrayOfTables(tables) => tables
            .iter()
            .enumerate()
            .find_map(|(index, table)| find_in_table(table, &format!("{at}[{index}]"), span)),
        toml_edit::Item::Value(value) => find_in_value(value, at, span),
        toml_edit::Item::None => None,
    }
}

/// As [`find_in_table`], for an inline table.
fn find_in_inline(
    table: &toml_edit::InlineTable,
    at: &str,
    span: &std::ops::Range<usize>,
) -> Option<String> {
    for (key, value) in table.iter() {
        if bare(key)
            && let Some(found) = find_in_value(value, &format!("{at}.{key}"), span)
        {
            return Some(found);
        }
    }
    for (key, _) in table.iter() {
        if holds(
            table.get_key_value(key).and_then(|(key, _)| key.span()),
            span,
        ) {
            return Some(at.to_owned());
        }
    }
    None
}

/// As [`find_in_item`], for a value.
fn find_in_value(
    value: &toml_edit::Value,
    at: &str,
    span: &std::ops::Range<usize>,
) -> Option<String> {
    if !holds(value.span(), span) {
        return None;
    }
    let deeper = match value {
        toml_edit::Value::Array(array) => array
            .iter()
            .enumerate()
            .find_map(|(index, value)| find_in_value(value, &format!("{at}[{index}]"), span)),
        toml_edit::Value::InlineTable(table) => find_in_inline(table, at, span),
        _ => None,
    };
    deeper.or_else(|| Some(at.to_owned()))
}

/// A refusal as a log line shows it, which [`ConfigError::logged`] gives. It lives in `file-io`
/// beside `FileError`, which shows the same way.
pub use file_io::file_error::Logged;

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
        Logged::new(text)
    }
}

impl ConfigError {
    /// A file of the server that does not read or write, as an error of the configuration: the same
    /// file, setting, line and problem, with no rule. A method rather than `From`, so the `?` of a
    /// reader that collects errors of the configuration keeps one type to infer.
    pub fn of_file(error: file_io::file_error::FileError) -> Self {
        Self {
            file: error.file,
            setting: error.setting,
            line: error.line,
            problem: error.problem,
            rule: None,
            reads: Reads::Unknown,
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
    /// text of the problem, which can quote the value, as the words of a check do here. A decode
    /// error quotes no value in either. An error that names no setting, no line and no rule says
    /// that the file could not be used. Break: the problem added to the summary.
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
        // The text of a decode error has the fixed words of a decode, which quote no value.
        assert!(!unparsable.to_string().contains("hunter2"), "{unparsable}");
        assert!(invalid.to_string().contains("hunter2"), "{invalid}");
        assert!(!unparsable.logged().to_string().contains("hunter2"));
        assert!(
            unparsable
                .logged()
                .to_string()
                .starts_with("/etc/tadoru/node.toml, setting acme_terms_agreed, line ")
        );
        let unreadable = ConfigError::unreadable(file, &std::io::Error::other("hunter2"));
        assert_eq!(
            unreadable.logged().to_string(),
            "/etc/tadoru/node.toml: the file could not be used"
        );
    }

    /// A value that its type refuses names the key whose value the parser marks, as a dotted path
    /// with the index of an entry of an array of tables or of an array. The words are the fixed
    /// words of a decode, made from the parser's. Break: the path of the table alone, or an index
    /// that is left out.
    #[test]
    fn a_value_that_its_type_refuses_names_its_key() {
        let server = |text: &str| {
            let source = toml::from_str::<crate::raw::Server>(text).expect_err(text);
            let error = ConfigError::unparsable(Path::new("server.toml"), &source, text);
            assert_eq!(
                error.problem,
                crate::decode_words::words(source.message()),
                "{text}"
            );
            error
        };
        for (text, setting) in [
            ("max_retries = -1\n", "max_retries"),
            ("latency_alpha = 30\nmax_retries = -1\n", "max_retries"),
            ("[zones]\ndefault_ttl = -1\n", "zones.default_ttl"),
            ("zones.default_ttl = -1\n", "zones.default_ttl"),
            ("zones = { default_ttl = -1 }\n", "zones.default_ttl"),
            ("forwarders = [\"192.0.2.1\", 3]\n", "forwarders[1]"),
        ] {
            let error = server(text);
            assert_eq!(error.setting.as_deref(), Some(setting), "{text}");
            assert!(error.line.is_some(), "{text}");
        }
        let blocking = "[[source]]\nid = \"a\"\nurl = \"https://a.example/list\"\n\n\
                        [[source]]\nid = \"b\"\nurl = \"https://b.example/list\"\n\n\
                        [[source]]\nid = \"c\"\nurl = \"https://c.example/list\"\nmin_rules = -1\n";
        let source =
            toml::from_str::<crate::raw::Blocking>(blocking).expect_err("a negative number");
        let error = ConfigError::unparsable(Path::new("blocking.toml"), &source, blocking);
        assert_eq!(error.setting.as_deref(), Some("source[2].min_rules"));
        assert_eq!(error.line, Some(12));
    }

    /// A value of a setting of transfers over TLS of a wrong shape gets the fixed words at its
    /// place, also where the parser puts its span on the header of a table, with the bad table in
    /// the second entry and the second rule of an array of tables. A syntax error and a key named
    /// twice keep the words of the parser, which repeat no part of the text. Controls: a value of
    /// another key has the fixed words of a decode, and `[[member]]` of a wrong type names no
    /// setting.
    /// Break: no call of `at_place` in `unparsable`, no `xot_table_at` (each header case names no
    /// setting), a header outside the settings of transfers (`[[member]]` names one), or a walk of
    /// the first table of an array of tables alone (the `[1]` cases fail).
    #[test]
    fn a_value_of_xot_gets_fixed_words() {
        const S: &str = "tadoru-sentinel-t48b";
        fn refused<T: serde::de::DeserializeOwned + std::fmt::Debug>(
            file: &str,
            text: &str,
        ) -> ConfigError {
            let source = toml::from_str::<T>(text).expect_err(text);
            ConfigError::unparsable(Path::new(file), &source, text)
        }
        let zone = |rest: &str| format!("name = \"home.arpa\"\n{rest}");
        let group = |second: &str| {
            zone(&format!(
                "[[group]]\nname = \"a\"\n[[group.transfer.allow]]\nfrom = [\"10.0.0.0/8\"]\n\
                 [[group]]\nname = \"b\"\n{second}"
            ))
        };
        let good_rule = "[[group.transfer.allow]]\nfrom = [\"10.0.0.0/8\"]\n";
        let rules = |second: &str| {
            format!("[[zones.transfer.allow]]\nclient_certificate = [\"a\"]\n{second}")
        };
        let cases: Vec<(&str, String, &str)> = vec![
            (
                "zone.toml",
                zone(&format!("primary_pins = \"{S}\"\n")),
                "primary_pins",
            ),
            (
                "zone.toml",
                zone("primary_pins = [\"a\", 1]\n"),
                "primary_pins[1]",
            ),
            (
                "zone.toml",
                zone(&format!("primary_client_certificate = \"{S}\"\n")),
                "primary_client_certificate",
            ),
            (
                "zone.toml",
                zone(&format!("transfer = \"{S}\"\n")),
                "transfer",
            ),
            (
                "zone.toml",
                zone(&format!("transfer.allow = \"{S}\"\n")),
                "transfer.allow",
            ),
            (
                "zone.toml",
                zone(&format!("transfer.allow = [\"{S}\"]\n")),
                "transfer.allow[0]",
            ),
            (
                "zone.toml",
                zone(&format!(
                    "[[transfer.allow]]\nclient_certificate = \"{S}\"\n"
                )),
                "transfer.allow[0].client_certificate",
            ),
            (
                "zone.toml",
                zone(&format!("[[transfer.allow]]\n{S} = 1\n")),
                "transfer.allow[0]",
            ),
            (
                "zone.toml",
                zone(&format!(
                    "[member]\n[[member.transfer.allow]]\nclient_certificate = \"{S}\"\n"
                )),
                "member.transfer.allow[0].client_certificate",
            ),
            (
                "zone.toml",
                zone(&format!(
                    "[member.transfer.allow]\nclient_certificate = [\"{S}\"]\n"
                )),
                "member.transfer.allow",
            ),
            (
                "zone.toml",
                group(&format!(
                    "[group.transfer.allow]\nclient_certificate = [\"{S}\"]\n"
                )),
                "group[1].transfer.allow",
            ),
            (
                "zone.toml",
                group(&format!(
                    "{good_rule}[[group.transfer.allow]]\n\
                     [group.transfer.allow.client_certificate]\n{S} = 1\n"
                )),
                "group[1].transfer.allow[1].client_certificate",
            ),
            (
                "server.toml",
                format!("[[zones.transfer.allow]]\nclient_certificate = \"{S}\"\n"),
                "zones.transfer.allow[0].client_certificate",
            ),
            (
                "server.toml",
                format!("[zones.transfer.allow]\nclient_certificate = [\"{S}\"]\n"),
                "zones.transfer.allow",
            ),
            (
                "server.toml",
                rules(&format!(
                    "[[zones.transfer.allow]]\n[zones.transfer.allow.client_certificate]\n{S} = 1\n"
                )),
                "zones.transfer.allow[1].client_certificate",
            ),
            (
                "server.toml",
                String::from("[[zones.transfer]]\n"),
                "zones.transfer[0]",
            ),
            (
                "server.toml",
                format!("zones.transfer.allow.client_certificate = [\"{S}\"]\n"),
                "zones.transfer",
            ),
        ];
        for (file, text, setting) in &cases {
            let error = match *file {
                "server.toml" => refused::<crate::raw::Server>(file, text),
                _ => refused::<crate::raw::Zone>(file, text),
            };
            assert_eq!(error.setting.as_deref(), Some(*setting), "{text}");
            assert_eq!(error.problem, crate::xot_input::WORDS, "{text}");
            assert!(!error.to_string().contains(S), "{error}");
        }
        // A syntax error and a key named twice name no setting, and the parser's words repeat no
        // byte of the text.
        for text in [
            zone(&format!("primary_pins = [\"{S}\n")),
            rules(&format!("[[zones.transfer.allow]]\n{S} = 1\n{S} = 2\n")),
        ] {
            let source = toml::from_str::<crate::raw::Server>(&text).expect_err(&text);
            let error = ConfigError::unparsable(Path::new("server.toml"), &source, &text);
            assert_eq!(error.setting, None, "{text}");
            assert!(!error.to_string().contains(S), "{error}");
        }
        // The scope: another key has the fixed words of a decode, not those of transfers over TLS.
        for (text, setting) in [
            (format!("max_retries = \"{S}\"\n"), "max_retries"),
            (
                format!("[zones]\ndefault_ttl = \"{S}\"\n"),
                "zones.default_ttl",
            ),
        ] {
            let source = toml::from_str::<crate::raw::Server>(&text).expect_err(&text);
            let error = ConfigError::unparsable(Path::new("server.toml"), &source, &text);
            assert_eq!(error.setting.as_deref(), Some(setting));
            assert_eq!(error.problem, crate::decode_words::words(source.message()));
            assert!(!error.problem.contains(S), "{error}");
        }
        let text = zone("[[member]]\nname = \"a\"\n");
        let source = toml::from_str::<crate::raw::Zone>(&text).expect_err(&text);
        let error = ConfigError::unparsable(Path::new("zone.toml"), &source, &text);
        assert_eq!(error.setting, None);
        assert_eq!(error.problem, crate::decode_words::words(source.message()));
    }

    /// An unknown key is text of the request, so a refusal names its table and never the key, and
    /// an unknown key at the top of the file names nothing. Text that is not TOML names nothing,
    /// and an error with no span keeps no setting. Break: the unknown key in the setting.
    #[test]
    fn an_unknown_key_names_its_table_and_never_itself() {
        let named = |text: &str| {
            let source = toml::from_str::<crate::raw::Server>(text).expect_err(text);
            ConfigError::unparsable(Path::new("server.toml"), &source, text).setting
        };
        assert_eq!(
            named("[zones]\nsecret_key_name = 1\n").as_deref(),
            Some("zones")
        );
        assert_eq!(
            named("zones.secret_key_name = 1\n").as_deref(),
            Some("zones")
        );
        assert_eq!(named("secret_key_name = 1\n"), None);
        // An inline table, and an inline table in an array, name their table and never the key.
        for (text, setting) in [
            ("zones = { hunter2 = 1 }\n", "zones"),
            ("forward = [{ hunter2 = 1 }]\n", "forward[0]"),
        ] {
            let source = toml::from_str::<crate::raw::Server>(text).expect_err(text);
            let error = ConfigError::unparsable(Path::new("server.toml"), &source, text);
            assert_eq!(error.setting.as_deref(), Some(setting), "{text}");
            assert!(!error.logged().to_string().contains("hunter2"), "{text}");
        }
        // A key that is not bare, such as one of a map, never enters a path.
        let text = "\"a b\" = -1\n";
        let source =
            toml::from_str::<std::collections::BTreeMap<String, u32>>(text).expect_err(text);
        let error = ConfigError::unparsable(Path::new("server.toml"), &source, text);
        assert_eq!(error.setting, None);
        let blocking =
            "[[source]]\nid = \"a\"\nurl = \"https://a.example/list\"\nsecret_key_name = 1\n";
        let source = toml::from_str::<crate::raw::Blocking>(blocking).expect_err("an unknown key");
        let error = ConfigError::unparsable(Path::new("blocking.toml"), &source, blocking);
        assert_eq!(error.setting.as_deref(), Some("source[0]"));
        assert!(!error.logged().to_string().contains("secret_key_name"));
        let text = "[";
        let source = toml::from_str::<toml::Value>(text).expect_err("not TOML");
        let error = ConfigError::unparsable(Path::new("server.toml"), &source, text);
        assert_eq!(error.setting, None);
    }

    /// A file of the server that does not read or write reads as the error of a configuration file
    /// with the same file, setting, line and problem, and no rule, in full and in the log. Break: the
    /// setting dropped by `of_file`.
    #[test]
    fn a_file_error_reads_as_the_error_of_a_configuration_file() {
        use file_io::file_error::FileError;
        let stub = Path::new("/var/lib/tadoru/zones/corp/stub.zone");
        let invalid = FileError::invalid(stub, "primaries", "names other primaries");
        let clock = Path::new("/var/lib/tadoru/aging.clock");
        let unwritable = FileError::unwritable(clock, &std::io::Error::other("the disk is full"));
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

    /// No string of this crate, or of `config` beside it, holds a run of spaces between two words. A
    /// message split over lines ends each line with `\` so the next line's indent goes, and a script
    /// that lost those backslashes joined four refusals with 13 to 21 spaces in them. Review found
    /// them. `config` held these rules before, and its messages stay held.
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
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        files(&root.join("src"), &mut sources);
        let ours = sources.len();
        files(&root.join("../config/src"), &mut sources);
        assert!(ours > 10, "the scan found the sources");
        assert!(
            sources.len() > ours + 10,
            "the scan found the sources of config"
        );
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
}
