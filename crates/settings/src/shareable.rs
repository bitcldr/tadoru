//! The settings as a person can share them in a bug report: each value by the rule of its row, with
//! stand-ins for names and addresses.
//!
//! The rows are an allowlist. A setting with no row never goes out: the walk starts from the rows
//! and only counts a key that none of them names. A row says how its value goes out, and no rule
//! copies a text of the file. [`Shared`] has no variant for one: a text in it is a constant of this
//! module or a [`StandIn`]. So a password or a name that somebody wrote in any setting stays out,
//! whatever the setting holds.
//!
//! A key that is no setting makes the server refuse the file, so none of its settings goes out. The
//! count of the keys with no row is of settings alone, which a test holds at none.
//!
//! [`shared_settings`] gives the settings of each file of a configuration, and [`shared_check`] says
//! which files of one a check refuses, and where.

use std::path::Path;

use serde::ser::{SerializeMap as _, SerializeSeq as _};

use dns_proto::RecordType;
use dns_proto::text::seconds_of;

use crate::{ConfigError, Node, Server, cross_file, node, raw, server};

mod entry_rows;
mod files;
mod live;
mod place;
mod rows;
mod stand_ins;

pub use files::{
    FileKind, Judged, SharedCheck, SharedFile, SharedRefusal, SharedSetting, shared_check,
    shared_settings,
};
pub use live::{Named, SharedChange, shared_change, shared_setting};
pub use place::{SharedAddress, SharedPlace};
pub use stand_ins::{StandIn, StandIns};

use rows::{Row, Rule};
use stand_ins::Kind;

/// One value as it goes out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Shared {
    /// The file does not set it. The server then has no value for it, takes the value of another
    /// setting or file, or takes a default of a kind of zone, as the manual says for each key.
    Unset,
    Flag(bool),
    /// A number, or the count of the entries of a list.
    Number(i64),
    /// A word of this module, never a text of the file.
    Word(&'static str),
    /// The prefix lengths of IPv4 and IPv6, such as `24/56`.
    Pair(u8, u8),
    Name(StandIn),
    Address(SharedAddress),
    Place(SharedPlace),
    RecordType(RecordType),
    /// The first entries of a list, and how many it left out.
    List(Vec<Shared>, usize),
    Table(SharedTable),
}

/// The settings of a file, or of one table in it, in the order of their rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedTable {
    settings: Vec<(&'static str, Shared)>,
    unlisted: usize,
}

impl SharedTable {
    /// Each setting that goes out, by its key.
    pub fn settings(&self) -> &[(&'static str, Shared)] {
        &self.settings
    }

    /// How many settings of this table have no row. Their names stay out.
    pub fn unlisted(&self) -> usize {
        self.unlisted
    }
}

/// The file does not read, or its check refuses it. It holds no reason, because the words of a
/// refusal can repeat a value of the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the file does not pass its check, so none of its settings can be shared")]
pub struct NotShared;

/// The settings of `text`, the text of a `node.toml`, with the defaults filled in.
///
/// # Errors
///
/// [`NotShared`] where the text does not pass the check of the file.
pub fn node_settings(text: &str, stand_ins: &mut StandIns) -> Result<SharedTable, NotShared> {
    let checked = checked_node(text).map_err(|_| NotShared)?;
    Ok(shared_table(rows::NODE, &checked, stand_ins))
}

/// The settings of `text`, the text of a `server.toml`, with the defaults filled in. A setting that
/// takes the value of another one where the file leaves it out shows the value that it takes.
///
/// # Errors
///
/// [`NotShared`] where the text does not pass the check of the file.
pub fn server_settings(text: &str, stand_ins: &mut StandIns) -> Result<SharedTable, NotShared> {
    let checked = checked_server(text).map_err(|_| NotShared)?;
    Ok(shared_table(rows::SERVER, &checked, stand_ins))
}

fn checked_node(text: &str) -> Result<toml::Table, ConfigError> {
    let path = Path::new(node::FILE);
    let raw: raw::Node =
        toml::from_str(text).map_err(|error| ConfigError::unparsable(path, &error, text))?;
    crate::as_table(path, &raw::Node::from(&Node::validate(raw, path)?))
}

/// The routes of the forwarders depend on `node.toml`, and no value here does, so the check leaves
/// them out, as `setting_value_of` does.
fn checked_server(text: &str) -> Result<toml::Table, ConfigError> {
    let path = Path::new(server::FILE);
    let raw: raw::Server =
        toml::from_str(text).map_err(|error| ConfigError::unparsable(path, &error, text))?;
    let checked = Server::validate_deferred(raw, path, cross_file::Judged::History)?;
    let mut table = crate::as_table(path, &raw::Server::from(&checked))?;
    for key in crate::TAKEN_FROM_ANOTHER {
        if let Some(value) = crate::taken_from_another(&checked, key) {
            table
                .entry(key)
                .or_insert_with(|| toml::Value::Integer(value));
        }
    }
    Ok(table)
}

/// The values of `table` that `rows` names, each by its rule.
fn shared_table(rows: &[Row], table: &toml::Table, stand_ins: &mut StandIns) -> SharedTable {
    let settings = rows
        .iter()
        .filter_map(|row| Some((row.key, shared(row.rule, table.get(row.key), stand_ins)?)))
        .collect();
    let unlisted = table
        .keys()
        .filter(|key| !rows.iter().any(|row| row.key == key.as_str()))
        .count();
    SharedTable { settings, unlisted }
}

/// The most entries of one list that go out. A file can hold a list of any length in its bound, and
/// an entry in memory is many times its text.
const MAX_ENTRIES: usize = 256;

/// The value of one setting by `rule`, or `None` where the rule keeps the setting out.
fn shared(rule: Rule, value: Option<&toml::Value>, stand_ins: &mut StandIns) -> Option<Shared> {
    match (rule, value) {
        (Rule::Out, _) => None,
        (Rule::Set, value) => Some(Shared::Word(match value {
            Some(_) => "set",
            None => "not set",
        })),
        (_, None) => Some(Shared::Unset),
        (Rule::Count, Some(toml::Value::Array(entries))) => Some(Shared::Number(
            i64::try_from(entries.len()).unwrap_or(i64::MAX),
        )),
        (_, Some(toml::Value::Array(entries))) => {
            let rule = match rule {
                Rule::WordOrNames(_, kind) => Rule::Name(kind),
                rule => rule,
            };
            Some(Shared::List(
                entries
                    .iter()
                    .take(MAX_ENTRIES)
                    .map(|entry| shared_entry(rule, entry, stand_ins))
                    .collect(),
                entries.len().saturating_sub(MAX_ENTRIES),
            ))
        }
        (_, Some(value)) => Some(shared_entry(rule, value, stand_ins)),
    }
}

/// One value that is no list. A value that its rule does not expect gives [`OTHER`].
fn shared_entry(rule: Rule, value: &toml::Value, stand_ins: &mut StandIns) -> Shared {
    let shown = match (rule, value) {
        (Rule::Value, toml::Value::Boolean(flag)) => Some(Shared::Flag(*flag)),
        (Rule::Value, toml::Value::Integer(number)) => Some(Shared::Number(*number)),
        (Rule::Table(rows), toml::Value::Table(table)) => {
            Some(Shared::Table(shared_table(rows, table, stand_ins)))
        }
        (_, toml::Value::String(text)) => shared_text(rule, text, stand_ins),
        _ => None,
    };
    shown.unwrap_or(OTHER)
}

/// What stands for a value that its rule does not expect.
const OTHER: Shared = Shared::Word("other");

/// The text of one setting or of one entry of a list, or `None` where the rule does not expect it.
fn shared_text(rule: Rule, text: &str, stand_ins: &mut StandIns) -> Option<Shared> {
    match rule {
        Rule::Word(words) => words
            .iter()
            .find(|word| **word == text)
            .map(|word| Shared::Word(word)),
        Rule::Pair if text == "off" => Some(Shared::Word("off")),
        Rule::Pair => {
            let (four, six) = text.split_once('/')?;
            Some(Shared::Pair(four.parse().ok()?, six.parse().ok()?))
        }
        // An address or a proxy that is turned off is an empty text in the file.
        Rule::Address | Rule::Place if text.is_empty() => Some(Shared::Word("off")),
        Rule::Address => SharedAddress::of(text, stand_ins).map(Shared::Address),
        Rule::AddressOrHost => Some(match SharedAddress::of(text, stand_ins) {
            Some(address) => Shared::Address(address),
            None => Shared::Name(stand_ins.name(Kind::Host, text)),
        }),
        Rule::Place => SharedPlace::of(text, stand_ins).map(Shared::Place),
        Rule::Forwarder => match SharedPlace::of_forwarder(text, stand_ins) {
            Some(place) => Some(Shared::Place(place)),
            None => SharedAddress::of(text, stand_ins).map(Shared::Address),
        },
        Rule::Name(kind) => Some(Shared::Name(stand_ins.name(kind, text))),
        Rule::WordOrName(word, _) | Rule::WordOrNames(word, _) if text == word => {
            Some(Shared::Word(word))
        }
        Rule::WordOrName(_, kind) | Rule::WordOrNames(_, kind) => {
            Some(Shared::Name(stand_ins.name(kind, text)))
        }
        Rule::RecordType if text == "*" => Some(Shared::Word("*")),
        Rule::RecordType => RecordType::parse(text).map(Shared::RecordType),
        Rule::Interval => seconds_of(&dns_proto::text::Word::new(text, false))
            .ok()
            .map(|seconds| Shared::Number(i64::from(seconds))),
        Rule::Value | Rule::Count | Rule::Set | Rule::Table(_) | Rule::Out => None,
    }
}

/// The last element of a list that is longer than [`MAX_ENTRIES`].
#[derive(serde::Serialize)]
struct LeftOut {
    left_out: usize,
}

impl serde::Serialize for Shared {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Unset => serializer.serialize_none(),
            Self::Flag(flag) => serializer.serialize_bool(*flag),
            Self::Number(number) => serializer.serialize_i64(*number),
            Self::Word(word) => serializer.serialize_str(word),
            Self::Pair(four, six) => serializer.collect_str(&format_args!("{four}/{six}")),
            Self::Name(name) => serializer.collect_str(name),
            Self::Address(address) => serializer.collect_str(address),
            Self::Place(place) => serializer.collect_str(place),
            Self::RecordType(record_type) => serializer.collect_str(record_type),
            Self::List(entries, left_out) => {
                let mut list = serializer.serialize_seq(None)?;
                for entry in entries {
                    list.serialize_element(entry)?;
                }
                if *left_out > 0 {
                    list.serialize_element(&LeftOut {
                        left_out: *left_out,
                    })?;
                }
                list.end()
            }
            Self::Table(table) => table.serialize(serializer),
        }
    }
}

/// A map of the settings. `unlisted` comes last, and only where a key has no row.
impl serde::Serialize for SharedTable {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        for (key, value) in &self.settings {
            map.serialize_entry(key, value)?;
        }
        if self.unlisted > 0 {
            map.serialize_entry("unlisted", &self.unlisted)?;
        }
        map.end()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
