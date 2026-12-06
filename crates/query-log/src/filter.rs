//! The filters of a page of the query log.
//!
//! Each filter is one fixed fragment of SQL, and each value of it a bound parameter. No text of a
//! request goes into a statement.

use std::net::IpAddr;

use dns_proto::Name;
use rusqlite::types::Value;

use super::{Kind, PolicyState, Source};

/// The most values that one filter takes.
pub const MAX_VALUES: usize = 16;

/// What a page asks of each row, beside its range of time. Different filters combine with AND,
/// and the values of one filter with OR. `Filter::default()` asks nothing, so every row matches.
///
/// A filter on a column under a privacy switch matches nothing in a row written with that switch
/// off, because the row holds no value there.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Filter {
    pub name: Option<NameFilter>,
    /// Part of the name: a row matches where its name holds this text.
    pub name_contains: Option<NamePart>,
    pub client: Option<IpAddr>,
    pub qtype: Option<Values<u16>>,
    pub rcode: Option<Values<u16>>,
    /// `Some(true)` for a failed answer: a question, not blocked, with a code other than NOERROR
    /// and NXDOMAIN. `Some(false)` for every other row.
    pub failure: Option<bool>,
    pub source: Option<Values<Source>>,
    pub policy: Option<Values<PolicyState>>,
    /// The name of one group, in `client_group`. No row from before migration 11 has one.
    pub group: Option<String>,
    pub client_name: Option<String>,
}

/// One to [`MAX_VALUES`] values of one filter, which match where any of them does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Values<T>(Vec<T>);

impl<T> Values<T> {
    /// `None` where `values` is empty or holds more than [`MAX_VALUES`].
    pub fn new(values: Vec<T>) -> Option<Self> {
        (1..=MAX_VALUES)
            .contains(&values.len())
            .then_some(Self(values))
    }
}

/// The name that a page asks for. It holds the name as `queries` holds it, the presentation form
/// in lower case with its last dot, as `write_batch` folds the column.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameFilter {
    name: String,
    /// The zone of a subtree filter, which `keeps` checks each candidate against. `None` for one
    /// name alone.
    zone: Option<Name<'static>>,
}

impl NameFilter {
    /// This name alone.
    pub fn exact(name: &Name<'_>) -> Self {
        Self {
            name: name.to_string().to_ascii_lowercase(),
            zone: None,
        }
    }

    /// This name and every name under it, on a boundary of labels. `None` for the root, which
    /// covers every name, so a caller leaves the filter out. A `Name` is never empty, so the root
    /// is the one zone that is refused.
    pub fn subtree(name: &Name<'_>) -> Option<Self> {
        (!name.is_root()).then(|| Self {
            name: name.to_string().to_ascii_lowercase(),
            zone: Some(name.clone().into_owned()),
        })
    }
}

/// Part of a name that a page asks for, as `queries` holds it: folded to lower case, and made of
/// the characters that the presentation form writes, `!` to `~`. Not empty, and
/// [`NamePart::MAX_LEN`] bytes at most. A row matches where its name holds the text as it is: `%`,
/// `_` and `\` are plain characters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamePart(String);

impl NamePart {
    /// The most bytes of a part. A rule of the search, not of DNS: a name with many escapes is
    /// longer in the log.
    pub const MAX_LEN: usize = 255;

    /// `None` where `text` is empty, is longer than [`NamePart::MAX_LEN`], or holds a byte that
    /// the column never holds: a space, a control character or a byte outside ASCII. The
    /// presentation form writes each of those as an escape, such as `\032`.
    pub fn new(text: &str) -> Option<Self> {
        ((1..=Self::MAX_LEN).contains(&text.len())
            && text.bytes().all(|byte| matches!(byte, b'!'..=b'~')))
        .then(|| Self(text.to_ascii_lowercase()))
    }
}

/// The index that the walk to older rows reads along: the time. No index holds a filter, so the
/// walk checks every filter on each row that it reads, and the bound of a page bounds that read.
pub(super) const TIME_INDEX: &str = "queries_by_time";

impl Filter {
    /// Whether a condition of the filter is outside the key of the index of the walk, so the walk
    /// along time checks it on each row that it reads. The walk reads `queries_by_time`, so that
    /// is every filter: `name` and `client` too, whose indexes went to make each write cheaper.
    /// Each field is named, so a new filter does not build until it is judged here.
    pub(super) fn beyond_key(&self) -> bool {
        let Self {
            name,
            name_contains,
            client,
            qtype,
            rcode,
            failure,
            source,
            policy,
            group,
            client_name,
        } = self;
        name.is_some()
            || client.is_some()
            || name_contains.is_some()
            || qtype.is_some()
            || rcode.is_some()
            || failure.is_some()
            || source.is_some()
            || policy.is_some()
            || group.is_some()
            || client_name.is_some()
    }

    /// Every filter, as fixed fragments joined by AND, with their values in order.
    pub(super) fn conditions(&self, sql: &mut Sql) {
        if let Some(name) = &self.name {
            let text = Value::Text(name.name.clone());
            if name.zone.is_some() {
                // An exact comparison of the end: `_` and `%` are characters here, and the dot in
                // front keeps `xexample.com.` out. `keeps` checks the boundary after.
                let suffix = Value::Text(format!(".{}", name.name));
                sql.and(
                    "(name = ? OR substr(name, -length(?)) = ?)",
                    [text, suffix.clone(), suffix],
                );
            } else {
                sql.and("name = ?", [text]);
            }
        }
        if let Some(part) = &self.name_contains {
            // `instr` reads no character as a wildcard, so the text needs no escape. A row with no
            // name gives NULL, and does not match.
            sql.and("instr(name, ?) > 0", [Value::Text(part.0.clone())]);
        }
        if let Some(client) = self.client {
            // The bytes of the address, as the row holds it.
            sql.and(
                "client = ?",
                [Value::Blob(
                    crate::address::Packed::of(client).bytes().to_vec(),
                )],
            );
        }
        if let Some(qtype) = &self.qtype {
            sql.any_of("qtype", qtype.0.iter().map(|&code| Value::from(code)));
        }
        if let Some(rcode) = &self.rcode {
            sql.any_of("rcode", rcode.0.iter().map(|&code| Value::from(code)));
        }
        if let Some(failure) = self.failure {
            // The "Failed" of the console. The three columns are NOT NULL, so `NOT` is the rest.
            let failed = if failure {
                "(kind = ? AND source <> ? AND rcode NOT IN (0, 3))"
            } else {
                "NOT (kind = ? AND source <> ? AND rcode NOT IN (0, 3))"
            };
            sql.and(
                failed,
                [Kind::Query.label(), Source::Blocked.label()]
                    .map(|word| Value::from(word.to_string())),
            );
        }
        if let Some(source) = &self.source {
            sql.any_of(
                "source",
                source
                    .0
                    .iter()
                    .map(|source| Value::from(source.label().to_string())),
            );
        }
        if let Some(policy) = &self.policy {
            sql.any_of(
                "policy",
                policy
                    .0
                    .iter()
                    .map(|policy| Value::from(policy.label().to_string())),
            );
        }
        if let Some(group) = &self.group {
            sql.and("client_group = ?", [Value::Text(group.clone())]);
        }
        if let Some(client_name) = &self.client_name {
            sql.and("client_name = ?", [Value::Text(client_name.clone())]);
        }
    }

    /// Whether a row that the SQL kept matches. Only `subtree` needs the check, which SQL cannot
    /// make: an escaped dot ends no label. The name is column 2 of the row, as `read_query_row`
    /// reads it. A name that does not read as a name is under no zone.
    pub(super) fn keeps(&self, row: &rusqlite::Row<'_>) -> rusqlite::Result<bool> {
        match self.name.as_ref().and_then(|name| name.zone.as_ref()) {
            Some(zone) => {
                let name: Option<String> = row.get(2)?;
                Ok(name
                    .and_then(|name| Name::from_text(&name))
                    .is_some_and(|name| name.is_subdomain_of(zone)))
            }
            None => Ok(true),
        }
    }
}

/// A statement built from fixed fragments, and the values of its parameters in order.
#[derive(Debug, Default)]
pub(super) struct Sql {
    pub(super) text: String,
    pub(super) values: Vec<Value>,
}

impl Sql {
    pub(super) fn new(text: &str) -> Self {
        Self {
            text: text.to_string(),
            values: Vec::new(),
        }
    }

    /// Text with no parameter, such as the end of a statement.
    pub(super) fn push(&mut self, text: &str) {
        self.text.push_str(text);
    }

    /// A fragment, and the values of its `?` in order.
    pub(super) fn and(&mut self, fragment: &str, values: impl IntoIterator<Item = Value>) {
        self.text.push_str(" AND ");
        self.text.push_str(fragment);
        self.values.extend(values);
    }

    /// `column IN (?, ...)`, with one parameter for each value. `column` is a name of this code.
    fn any_of(&mut self, column: &str, values: impl ExactSizeIterator<Item = Value>) {
        let marks = vec!["?"; values.len()].join(", ");
        self.and(&format!("{column} IN ({marks})"), values);
    }
}

mod segments;

#[cfg(test)]
mod segments_tests;
#[cfg(test)]
mod tests;

pub(crate) use segments::Names;
