//! The settings of transfers over TLS as a history shows them: the names and the values of the
//! settings that a revision changed, in the rows of the ledger and in the values before and after.
//!
//! A value of such a setting can be a key pasted into the wrong field. So a value shows where it
//! decodes alone: a pin, a network and a flag. A TSIG key name of a rule of transfers names a key,
//! and a key inside such a setting that no file holds is text of the operator, so neither shows.

use std::borrow::Cow;

use toml::Value;

/// The value that a history shows in place of a value of a setting of transfers over TLS that
/// does not decode, or that names a key.
pub const HIDDEN: &str = "a value of transfers over TLS that does not decode or that names a key, \
                          which a history does not show";

/// Where a key or a value stands among the settings of transfers over TLS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum At {
    /// Outside them, where a key of [`super::KEYS`] starts one.
    Outside,
    /// A `transfer` table, which holds `allow`.
    Transfer,
    /// `allow` of a `transfer`, a list of rules.
    Rules,
    /// One rule of `allow`.
    Rule,
    /// A list of pins: `primary_pins`, or `client_certificate` of a rule.
    Pins,
    /// `primary_client_certificate`, or `encrypted` of a rule.
    Flag,
    /// `from` of a rule, a list of networks.
    Networks,
    /// `key` of a rule, a list of the names of TSIG keys.
    KeyNames,
    /// A key that no file holds at its place, or a place below a value that is not a table.
    Unknown,
}

impl At {
    /// The place of the key `key` inside a table at this place.
    fn inside(self, key: &str) -> Self {
        match (self, key) {
            (Self::Outside, "transfer") => Self::Transfer,
            (Self::Outside, "primary_pins" | "client_certificate") => Self::Pins,
            (Self::Outside, "primary_client_certificate") => Self::Flag,
            (Self::Outside, _) => Self::Outside,
            (Self::Transfer, "allow") => Self::Rules,
            (Self::Rule, "from") => Self::Networks,
            (Self::Rule, "key") => Self::KeyNames,
            (Self::Rule, "encrypted") => Self::Flag,
            (Self::Rule, "client_certificate") => Self::Pins,
            _ => Self::Unknown,
        }
    }

    /// The place of an item of a list at this place.
    fn item(self) -> Self {
        match self {
            Self::Outside => Self::Outside,
            Self::Rules => Self::Rule,
            // Each item of these lists is judged by itself in [`shown_at`].
            Self::Pins | Self::Networks | Self::KeyNames => self,
            _ => Self::Unknown,
        }
    }
}

fn hidden() -> Value {
    Value::String(String::from(HIDDEN))
}

/// The value at `at`, as a history shows it.
fn shown_at(at: At, value: &Value) -> Value {
    match (at, value) {
        (At::Outside, Value::Table(table)) => Value::Table(
            table
                .iter()
                .map(|(key, value)| (key.clone(), shown_at(at.inside(key), value)))
                .collect(),
        ),
        (At::Outside, Value::Array(items)) => {
            Value::Array(items.iter().map(|item| shown_at(at.item(), item)).collect())
        }
        (At::Outside, value) => value.clone(),
        // A table or a rule with a key that no file holds there shows whole as hidden, as its
        // key is text of the operator.
        (At::Transfer | At::Rule, Value::Table(table)) => {
            match table.keys().all(|key| at.inside(key) != At::Unknown) {
                true => Value::Table(
                    table
                        .iter()
                        .map(|(key, value)| (key.clone(), shown_at(at.inside(key), value)))
                        .collect(),
                ),
                false => hidden(),
            }
        }
        (At::Rules | At::Pins | At::Networks | At::KeyNames, Value::Array(items)) => {
            Value::Array(items.iter().map(|item| item_of(at, item)).collect())
        }
        (At::Flag, Value::Boolean(flag)) => Value::Boolean(*flag),
        _ => hidden(),
    }
}

/// An item of the list at `at`, as a history shows it: a rule by its keys, a pin and a network
/// where it decodes, and never the name of a TSIG key.
fn item_of(at: At, item: &Value) -> Value {
    let decodes = match (at, item) {
        (At::Rules, _) => return shown_at(at.item(), item),
        (At::Pins, Value::String(text)) => dns_proto::KeyPin::from_text(text).is_some(),
        (At::Networks, Value::String(text)) => dns_proto::IpNet::parse(text).is_some(),
        _ => false,
    };
    match decodes {
        true => item.clone(),
        false => hidden(),
    }
}

/// The place of `keys`, the keys of the name of a setting from its start, and how many of them a
/// history shows: all of them, or those before the first key that no file holds at its place.
fn place_of<'k>(keys: impl IntoIterator<Item = &'k str>) -> (At, Option<usize>) {
    let mut at = At::Outside;
    for (index, key) in keys.into_iter().enumerate() {
        at = at.inside(key);
        if at == At::Unknown {
            return (at, Some(index));
        }
    }
    (at, None)
}

/// A setting that a revision changed, as a history shows it: its name, and its value before and
/// after.
#[derive(Debug, Clone, PartialEq)]
pub struct Shown<'v> {
    /// The dotted name.
    pub name: String,
    /// The value before, where the side held the setting.
    pub before: Option<Cow<'v, Value>>,
    /// The value after, where the side holds the setting.
    pub after: Option<Cow<'v, Value>>,
}

/// The setting whose name has the keys `keys`, as the tables of a file hold them, that changed
/// from `before` to `after`, as a history shows it. Outside the settings of transfers over TLS it
/// stays as it is. Inside them a value shows where it decodes alone, and [`HIDDEN`] shows in
/// place of each other value and of each TSIG key name of a rule. A name that goes on below a key
/// that no file holds there, such as `transfer.x`, shows by the keys before it, `transfer`, with
/// [`HIDDEN`] on each side that holds it. The keys come from the parse of the file, so no name is
/// read back, and a name of any depth is judged by its keys.
pub fn shown<'v>(keys: &[&str], before: Option<&'v Value>, after: Option<&'v Value>) -> Shown<'v> {
    let (at, cut) = place_of(keys.iter().copied());
    let side = |value: Option<&'v Value>| match (at, cut) {
        // A value outside them that holds no key of one is borrowed as it is.
        (At::Outside, _) => value.map(|value| match super::in_toml(value) {
            true => Cow::Owned(shown_at(At::Outside, value)),
            false => Cow::Borrowed(value),
        }),
        (_, Some(_)) => value.map(|_| Cow::Owned(hidden())),
        (at, None) => value.map(|value| Cow::Owned(shown_at(at, value))),
    };
    let shown_keys = match cut {
        Some(cut) => keys.get(..cut).unwrap_or_default(),
        None => keys,
    };
    Shown {
        name: name_of(shown_keys),
        before: side(before),
        after: side(after),
    }
}

/// The dotted name of `keys`, each quoted as TOML quotes it where it is not a bare key, so
/// `"home.arpa"` stays one key.
fn name_of(keys: &[&str]) -> String {
    keys.iter()
        .map(|key| toml_edit::Key::new(*key).to_string())
        .collect::<Vec<_>>()
        .join(".")
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
