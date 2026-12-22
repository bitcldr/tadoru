//! The settings of transfers over TLS and QUIC by their place, so each decoder that can repeat the
//! value of such a setting in a refusal gives fixed words in its place.
//!
//! A value of one of these settings can be a key pasted into the wrong field, or the text of a
//! certificate. A refusal goes to the caller, the ledger of the revisions and the health report,
//! which a viewer reads, so a refusal at such a place repeats no part of the value.

/// The keys of the settings of transfers over TLS and QUIC, at any depth. Each `transfer` of the
/// files is the table of the rules of a transfer, whose `allow` holds `client_certificate`. A new
/// key of such a setting goes here, with a name of its own.
pub const KEYS: [&str; 4] = [
    "primary_pins",
    "primary_client_certificate",
    "client_certificate",
    "transfer",
];

/// The words of a refusal at a place of [`KEYS`], in place of the words of the decoder.
pub const WORDS: &str = "does not have the shape of a setting of transfers over TLS. primary_pins \
                         and client_certificate are lists of pins, each a string. \
                         primary_client_certificate is true or false. transfer.allow is a list of \
                         tables of rules. This error repeats no part of the value";

/// Whether `place`, as a refusal names it, bare keys joined by `.` with `[i]` after a key, has a
/// key of [`KEYS`].
pub fn at_place(place: &str) -> bool {
    place
        .split('.')
        .any(|part| KEYS.contains(&part.split('[').next().unwrap_or(part)))
}

/// Whether `setting`, a setting of a change read as a TOML key path, has a key of [`KEYS`]. A
/// setting that does not read counts too: its refusal comes later, and its value is not shown
/// first.
pub fn at_setting(setting: &str) -> bool {
    toml_edit::Key::parse(setting).map_or(true, |keys| {
        keys.iter().any(|key| KEYS.contains(&key.get()))
    })
}

/// How a setting that does not read shows, where it holds the name of a key of [`KEYS`] or a `\`.
pub const UNREAD: &str = "a setting that does not read";

/// `setting`, a setting of a change read as a TOML key path, as a refusal or a summary shows it.
/// Where a key of [`KEYS`] is in it, its keys up to that key, and `allow` after `transfer`, joined
/// by `.`, so no key inside such a setting shows: `member.'transfer'.x` shows as
/// `member.transfer`. Each key shown is a bare key once read, and the keys stop before one that is
/// not: a quoted key such as `'zones[1]'` would read back as a key with an index, which the place
/// of a refusal keeps. Where no key is left, and where a setting does not read and holds the name
/// of a key of [`KEYS`] or a `\`, which can spell one, the setting shows as [`UNREAD`]. Every other
/// setting shows as it is.
pub fn shown_setting(setting: &str) -> std::borrow::Cow<'_, str> {
    use std::borrow::Cow;
    let Ok(keys) = toml_edit::Key::parse(setting) else {
        return match names_xot(setting) {
            true => Cow::Borrowed(UNREAD),
            false => Cow::Borrowed(setting),
        };
    };
    let Some(at) = keys.iter().position(|key| KEYS.contains(&key.get())) else {
        return Cow::Borrowed(setting);
    };
    let through = match (keys[at].get(), keys.get(at + 1).map(toml_edit::Key::get)) {
        ("transfer", Some("allow")) => at + 1,
        _ => at,
    };
    let shown: Vec<&str> = keys[..=through]
        .iter()
        .map(toml_edit::Key::get)
        .take_while(|key| bare_key(key))
        .collect();
    match shown.is_empty() {
        true => Cow::Borrowed(UNREAD),
        false => Cow::Owned(shown.join(".")),
    }
}

/// Whether `setting`, a setting of a change as its text came, names a setting of transfers over
/// TLS: a key of [`KEYS`] where it reads as a TOML key path, and where it does not, the name of
/// such a key or a `\`, which can spell one.
pub fn names_xot(setting: &str) -> bool {
    match toml_edit::Key::parse(setting) {
        Ok(keys) => keys.iter().any(|key| KEYS.contains(&key.get())),
        Err(_) => KEYS.iter().any(|key| setting.contains(key)) || setting.contains('\\'),
    }
}

/// The last sentence of the fixed words of a refusal of an entry of a rule of transfers.
pub const NO_PART: &str = "This error repeats no part of the value";

/// Whether `problem`, the words of a refusal, are fixed words of a setting of transfers over TLS,
/// which repeat no part of a value: [`WORDS`], [`EDIT_WORDS`], a refusal of a rule of transfers in
/// words of its own, or the refusal of an entry of a rule. The match is exact, so no words that
/// hold a part of a request pass for them.
pub fn is_fixed(problem: &str) -> bool {
    problem == WORDS
        || problem == EDIT_WORDS
        || crate::transfer::RULE_WORDS.contains(&problem)
        || problem
            .strip_suffix(NO_PART)
            .and_then(|words| words.strip_suffix(". "))
            .is_some_and(|words| crate::transfer::ENTRY_WORDS.contains(&words))
}

/// The words of a refusal of the edit of a setting of transfers over TLS, or of a setting whose
/// value holds one, in place of the words of the editor, which can repeat a key of the setting or
/// the value.
pub const EDIT_WORDS: &str = "is not a change that this file can take for a setting of transfers \
                              over TLS. Send transfer.allow, primary_pins, \
                              primary_client_certificate or client_certificate by its own name, \
                              or the whole file. This error repeats no part of the setting past \
                              that place or of the value";

/// `error`, a refusal of the edit of `setting` whose setting or value names a setting of
/// transfers over TLS, with fixed words: its setting is the place that the editor found below
/// `setting` as [`kept_place`] keeps it, or else `setting` as [`shown_setting`] shows it
/// ([`edit_place`]), and its words stay where they are fixed ([`is_fixed`]), else they are
/// [`EDIT_WORDS`]. The file and the line stay.
pub fn withheld(error: crate::error::ConfigError, setting: &str) -> crate::error::ConfigError {
    let place = edit_place(error.setting.as_deref(), setting);
    let problem = match is_fixed(&error.problem) {
        true => error.problem,
        false => String::from(EDIT_WORDS),
    };
    crate::error::ConfigError {
        setting: place,
        problem,
        ..error
    }
}

/// The place that [`withheld`] gives a refusal of the edit of `setting` whose editor named
/// `place`, built of parts that a parser made alone. Where `setting` reads as bare keys and
/// `place` goes on below them, by an index or a key, the place goes on inside the value, whose
/// walk made each index: the place as [`kept_place`] keeps it. Every other place, such as the
/// start of a setting that does not read or that has too many parts, which can hold an index that
/// the caller wrote, gives `setting` as [`shown_setting`] shows it, from the keys of its parse.
fn edit_place(place: Option<&str>, setting: &str) -> Option<String> {
    let below = place.and_then(|place| {
        let keys = toml_edit::Key::parse(setting).ok()?;
        if !keys.iter().all(|key| bare_key(key.get())) {
            return None;
        }
        let read: Vec<&str> = keys.iter().map(toml_edit::Key::get).collect();
        let rest = place.strip_prefix(read.join(".").as_str())?;
        (rest.starts_with('[') || rest.starts_with('.')).then(|| kept_place(place))
    });
    below.unwrap_or_else(|| Some(shown_setting(setting).into_owned()))
}

/// The keys that a place of a refusal keeps where its words are fixed, each a key of the files:
/// the tables that hold a setting of transfers over TLS, the keys of those settings, and the keys
/// of a rule of transfers.
const KEPT: [&str; 11] = [
    "zones",
    "member",
    "group",
    "transfer",
    "allow",
    "primary_pins",
    "primary_client_certificate",
    "client_certificate",
    "from",
    "key",
    "encrypted",
];

/// The keys of [`KEPT`] that name a list of the files, which a place gives one index: a list of
/// profiles, of rules, of pins and of the entries of a rule.
const LISTS: [&str; 6] = [
    "group",
    "allow",
    "primary_pins",
    "client_certificate",
    "from",
    "key",
];

/// `place`, the place of a refusal, bare keys joined by `.` with `[i]` after a key, as a refusal in
/// fixed words keeps it: the keys of [`KEPT`] from the start, each with one index where it names a
/// list of [`LISTS`]. A key that is not one of them ends the place, so does a quoted key or a
/// member name that reads as a key with an index, such as `zones[123]`, so no text of a request
/// shows. `None` where no key is kept.
pub fn kept_place(place: &str) -> Option<String> {
    let kept: Vec<&str> = place
        .split('.')
        .take_while(|part| {
            let (key, index) = part.split_at(part.find('[').unwrap_or(part.len()));
            let indexes: Vec<&str> = index.split_terminator(']').collect();
            KEPT.contains(&key)
                && indexes.len() <= usize::from(LISTS.contains(&key))
                && indexes
                    .iter()
                    .all(|one| one.strip_prefix('[').is_some_and(all_digits))
        })
        .collect();
    (!kept.is_empty()).then(|| kept.join("."))
}

/// A key that a TOML file writes bare, as every key of a type of the configuration is.
fn bare_key(key: &str) -> bool {
    !key.is_empty()
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

fn all_digits(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit())
}

/// Whether `text`, a TOML value as the text of a change, holds a key of [`KEYS`] at any depth. A
/// text that does not read counts where it holds the name of a key or an escape, which can spell
/// one.
pub fn in_value(text: &str) -> bool {
    match crate::toml_text::editable(&format!("value = {text}")) {
        Ok(document) => in_table_like(document.as_table()),
        Err(_) => KEYS.iter().any(|key| text.contains(key)) || text.contains('\\'),
    }
}

/// Whether `value` holds a key of [`KEYS`] at any depth.
pub fn in_toml(value: &toml::Value) -> bool {
    match value {
        toml::Value::Table(table) => table
            .iter()
            .any(|(key, value)| KEYS.contains(&key.as_str()) || in_toml(value)),
        toml::Value::Array(items) => items.iter().any(in_toml),
        _ => false,
    }
}

fn in_table_like(table: &dyn toml_edit::TableLike) -> bool {
    table
        .iter()
        .any(|(key, item)| KEYS.contains(&key) || in_item(item))
}

fn in_item(item: &toml_edit::Item) -> bool {
    match item {
        toml_edit::Item::Table(table) => in_table_like(table),
        toml_edit::Item::ArrayOfTables(tables) => tables.iter().any(|table| in_table_like(table)),
        toml_edit::Item::Value(value) => in_edit_value(value),
        toml_edit::Item::None => false,
    }
}

fn in_edit_value(value: &toml_edit::Value) -> bool {
    match value {
        toml_edit::Value::InlineTable(table) => in_table_like(table),
        toml_edit::Value::Array(items) => items.iter().any(in_edit_value),
        _ => false,
    }
}

mod shown;
pub use shown::{HIDDEN, Shown, shown};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
