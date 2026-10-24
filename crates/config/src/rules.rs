//! What `config` checks about each setting, as a table that a schema and a test can read.
//!
//! Each file has its table beside the consts that its checks read, such as [`Server::RULES`], so a
//! limit names the const and does not copy its number. The tests below hold each rule to the check
//! of its file: a limit that drifts from the check fails the build, and so does a setting with no
//! rule. See `docs/10-web-console/03-settings-forms.md`.
//!
//! [`Server::RULES`]: crate::Server::RULES

/// What `config` checks about one setting, for the schema and for the default file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rule {
    /// The setting as the file spells it. A key of `[zones]` is `zones.retry`.
    pub setting: &'static str,
    /// What a schema keyword can say about it. Empty for an address, for example.
    pub limits: &'static [Limit],
    /// Whether a change of it takes effect at once.
    pub applies: Applies,
    /// The default as TOML text, for a key of one entry of an array of tables alone. A setting of
    /// the file takes its default from the code, and a test refuses `Some` there.
    pub default: Option<&'static str>,
}

/// One bound of a setting that a keyword of JSON Schema can say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Limit {
    /// A number from `least` to `most`, both included.
    Range { least: i64, most: i64 },
    /// A number of at least this, with no top but that of its type.
    AtLeast(i64),
    /// The closed words of a setting, such as `forward` and `recurse`.
    Choices(&'static [&'static str]),
    /// A string of this many characters, from the least to the most.
    Length { least: usize, most: usize },
    /// A string of at most this many bytes.
    Bytes(usize),
    /// A string that matches this regular expression, in the syntax of JSON Schema.
    Pattern(&'static str),
    /// A list of at least this many entries.
    LeastItems(usize),
    /// A list of at most this many entries.
    MostItems(usize),
    /// An array of tables, such as `[[forward]]`, of at most this many entries.
    Tables(usize),
}

/// When a change of a setting takes effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Applies {
    /// The revision that holds the change serves it.
    AtOnce,
    /// Some changes of it wait for a restart. The description of the setting says which.
    SometimesAfterRestart,
}

impl Rule {
    /// The rule of a setting of a file, which takes its default from the code and a change of which
    /// applies at once. The builders below change the rest.
    pub const fn of(setting: &'static str, limits: &'static [Limit]) -> Self {
        Self {
            setting,
            limits,
            applies: Applies::AtOnce,
            default: None,
        }
    }

    /// The same rule, with a change of it taking effect as `applies` says.
    pub const fn with_applies(self, applies: Applies) -> Self {
        Self { applies, ..self }
    }

    /// The same rule, with `default` as its default in TOML text, for a key of one entry of an
    /// array of tables.
    pub const fn with_default(self, default: &'static str) -> Self {
        Self {
            default: Some(default),
            ..self
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::collections::BTreeSet;
    use std::path::Path;

    use super::*;
    use crate::{Server, raw};

    /// What a file text comes to: the checked file, or the setting the refusal names. A refusal of
    /// the TOML type, such as `-1` for an unsigned number, names no setting.
    fn outcome(text: &str) -> Result<Server, Option<String>> {
        let raw: raw::Server = toml::from_str(text).map_err(|_| None)?;
        Server::validate(raw, Path::new("server.toml")).map_err(|error| error.setting)
    }

    /// Asserts that the text passes, and that the same setting at `refused` is refused with the
    /// setting named.
    fn holds(setting: &str, text: &str, refused: &str) {
        if let Err(named) = outcome(text) {
            panic!("{setting}: {text:?} is refused with {named:?}, and its rule allows it");
        }
        match outcome(refused) {
            Ok(_) => panic!("{setting}: {refused:?} passes, and its rule refuses it"),
            // The type of the setting refuses a negative number before the check reads it.
            Err(None) if refused.contains(&format!("{setting} = -")) => {}
            Err(named) => assert_eq!(
                named.as_deref(),
                Some(setting),
                "{setting}: {refused:?} is refused for another setting"
            ),
        }
    }

    /// The end of a range that a setting beside another is written at.
    #[derive(Clone, Copy)]
    enum End {
        Least,
        Most,
    }

    /// The settings whose ends meet a rule between two settings, and the others that the text
    /// writes with each, at the end of their own range that lets every end of the first pass. So the
    /// test reads no default: `upstream_timeout_ms` is at most `resolution_deadline_ms`, and
    /// `minimum_ttl` and `prefetch_minimum_ttl` are at most `maximum_ttl`.
    const BESIDE: &[(&str, &[(&str, End)])] = &[
        (
            "upstream_timeout_ms",
            &[("resolution_deadline_ms", End::Most)],
        ),
        (
            "resolution_deadline_ms",
            &[("upstream_timeout_ms", End::Least)],
        ),
        ("minimum_ttl", &[("maximum_ttl", End::Most)]),
        ("prefetch_minimum_ttl", &[("maximum_ttl", End::Most)]),
        (
            "maximum_ttl",
            &[
                ("minimum_ttl", End::Least),
                ("prefetch_minimum_ttl", End::Least),
            ],
        ),
    ];

    fn end_of(setting: &str, end: End) -> i64 {
        let rule = Server::RULES.iter().find(|rule| rule.setting == setting);
        match (rule.map(|rule| rule.limits), end) {
            (Some([Limit::Range { least, .. }]), End::Least) => *least,
            (Some([Limit::Range { most, .. }]), End::Most) => *most,
            (other, _) => panic!("{setting} has no range to write beside another: {other:?}"),
        }
    }

    /// The setting at `value`, with the settings beside it where `BESIDE` names them.
    fn number(setting: &str, value: i64) -> String {
        let mut text = String::new();
        for (_, others) in BESIDE.iter().filter(|(one, _)| *one == setting) {
            for &(other, end) in *others {
                text.push_str(&format!("{other} = {}\n", end_of(other, end)));
            }
        }
        text.push_str(&format!("{setting} = {value}\n"));
        text
    }

    /// The `at`-th of a run of distinct entries that the check of `setting` takes, as TOML. A
    /// setting that gains a count limit gains its sample here, or the test below names it.
    fn entry(setting: &str, at: usize) -> String {
        match setting {
            "root_hints" => format!("\"192.0.2.{}\"", at + 1),
            "ecs_exclude" | "rebind_allow" => format!("\"n{at}.example\""),
            "rebind_inside" => format!("\"10.{at}.0.0/16\""),
            "rebind_nat64" => format!("\"64:ff9b:1:{at:x}::/64\""),
            "forward" => format!("[[forward]]\nsuffix = \"s{at}.lan\"\nto = [\"192.0.2.1\"]\n"),
            "negative_trust_anchor" => format!(
                "[[negative_trust_anchor]]\nsuffix = \"s{at}.example\"\n\
                 until = 2026-10-01T18:00:00Z\n"
            ),
            other => panic!("{other} has a count limit and no sample of an entry"),
        }
    }

    fn list(setting: &str, count: usize) -> String {
        let entries: Vec<String> = (0..count).map(|at| entry(setting, at)).collect();
        format!("{setting} = [{}]\n", entries.join(", "))
    }

    fn tables(setting: &str, count: usize) -> String {
        (0..count).map(|at| entry(setting, at)).collect()
    }

    /// Each limit of `Server::RULES` is the one `Server::validate` enforces: each end passes, and
    /// one past it is refused with the setting named.
    #[test]
    fn each_rule_of_server_toml_is_the_check_of_server_toml() {
        for rule in Server::RULES {
            let setting = rule.setting;
            assert_eq!(
                rule.default, None,
                "{setting} takes its default from the code"
            );
            for limit in rule.limits {
                match *limit {
                    Limit::Range { least, most } => {
                        holds(
                            setting,
                            &number(setting, least),
                            &number(setting, least - 1),
                        );
                        holds(setting, &number(setting, most), &number(setting, most + 1));
                    }
                    Limit::AtLeast(least) => {
                        holds(
                            setting,
                            &number(setting, least),
                            &number(setting, least - 1),
                        );
                    }
                    Limit::Choices(words) => {
                        let refused = format!("{setting} = \"no-such-word\"\n");
                        for word in words {
                            holds(setting, &format!("{setting} = \"{word}\"\n"), &refused);
                        }
                    }
                    Limit::LeastItems(least) => {
                        holds(setting, &list(setting, least), &list(setting, least - 1));
                    }
                    Limit::MostItems(most) => {
                        holds(setting, &list(setting, most), &list(setting, most + 1));
                    }
                    Limit::Tables(most) => {
                        holds(setting, &tables(setting, most), &tables(setting, most + 1));
                    }
                    Limit::Length { .. } | Limit::Bytes(_) | Limit::Pattern(_) => {
                        panic!("{setting}: server.toml has no string limit to test yet")
                    }
                }
            }
        }
    }

    /// The property names of the schema of a raw type.
    fn properties<T: utoipa::PartialSchema>() -> BTreeSet<String> {
        let schema = serde_json::to_value(T::schema()).expect("a schema is JSON");
        let properties = schema["properties"]
            .as_object()
            .expect("the schema of a file is an object with properties");
        properties.keys().cloned().collect()
    }

    /// Every property of `raw::Server` has a rule, and every rule a property. `zones` is a table
    /// whose keys have rules of their own, under their dotted names.
    #[test]
    fn each_setting_of_server_toml_has_one_rule() {
        let mut settings: Vec<&str> = Server::RULES.iter().map(|rule| rule.setting).collect();
        settings.sort_unstable();
        let before = settings.len();
        settings.dedup();
        assert_eq!(
            settings.len(),
            before,
            "a setting of server.toml has two rules"
        );

        let mut properties = properties::<raw::Server>();
        assert!(properties.remove("zones"), "raw::Server has no [zones]");
        let ruled: BTreeSet<String> = settings.iter().map(|s| (*s).to_string()).collect();
        assert_eq!(
            properties.difference(&ruled).collect::<Vec<_>>(),
            Vec::<&String>::new(),
            "these settings of server.toml have no rule"
        );
        assert_eq!(
            ruled.difference(&properties).collect::<Vec<_>>(),
            Vec::<&String>::new(),
            "these rules name no setting of server.toml"
        );
    }
}
