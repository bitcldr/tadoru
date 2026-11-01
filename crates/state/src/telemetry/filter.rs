//! The filters of a page of the query log (`docs/10-web-console/06-query-log.md`, "The filters").
//!
//! Each filter is one fixed fragment of SQL, and each value of it a bound parameter. No text of a
//! request goes into a statement.

use std::net::IpAddr;

use rusqlite::types::Value;

use super::{Kind, Policy, Source};

/// The most values that one filter takes.
pub const MAX_VALUES: usize = 16;

/// What a page asks of each row, beside its range of time. Different filters combine with AND,
/// and the values of one filter with OR. `Filter::default()` asks nothing, so every row matches.
///
/// A filter on a column under a privacy switch matches nothing in a row written with that switch
/// off, because the row holds no value there.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Filter {
    pub client: Option<IpAddr>,
    pub qtype: Option<Values<u16>>,
    pub rcode: Option<Values<u16>>,
    /// `Some(true)` for a failed answer: a question, not blocked, with a code other than NOERROR
    /// and NXDOMAIN. `Some(false)` for every other row.
    pub failure: Option<bool>,
    pub source: Option<Values<Source>>,
    pub policy: Option<Values<Policy>>,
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

/// The index that the walk to older rows reads along (`06-query-log.md`, "Each answer reads a
/// bounded number of rows").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Along {
    Time,
    Client,
}

impl Along {
    pub(super) const fn index(self) -> &'static str {
        match self {
            Self::Time => "queries_by_time",
            Self::Client => "queries_by_client",
        }
    }
}

impl Filter {
    pub(super) fn along(&self) -> Along {
        if self.client.is_some() {
            Along::Client
        } else {
            Along::Time
        }
    }

    /// Every filter, as fixed fragments joined by AND, with their values in order.
    pub(super) fn conditions(&self, sql: &mut Sql) {
        if let Some(client) = self.client {
            sql.and("client = ?", [Value::Text(client.to_string())]);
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

#[cfg(test)]
mod tests;
