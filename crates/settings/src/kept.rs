//! The values before and after a change that the audit keeps.
//!
//! A generation goes after ten changes, and the audit stays for a year. So the row of a change keeps
//! the values itself, and only those that are safe to keep: each setting has a [`Class`] in the
//! tables of [`classes`]. A free text, a path, a name of a key and each setting of transfers over TLS
//! say that they changed and no more. A key that no table holds is counted and not named.
//!
//! A list keeps the entries that came and went, and not itself twice: one more name in a list of
//! thousands is then one entry.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use serde::{Deserialize, Serialize};
use toml::{Table, Value};

mod classes;
#[cfg(test)]
mod tests;

use classes::Class;

/// The most bytes of JSON that the values of one change take.
pub const MAX_KEPT_BYTES: usize = 64 * 1024;

/// What the audit keeps of one change.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct KeptChanges {
    /// Each file that differs, in the order of the paths.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<KeptPath>,
    /// How many more files differ, which did not fit.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub more: u64,
    /// The record of the revision before did not read, so nothing is known of what changed.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unread: bool,
}

/// One file that differs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct KeptPath {
    pub file: String,
    #[serde(flatten)]
    pub kept: KeptPart,
}

/// What the audit keeps of one file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum KeptPart {
    /// The values of a file of settings.
    Values(KeptFile),
    /// How many lines of a file of records or of a list came and went. A line that moved is neither.
    Lines { added: u64, removed: u64 },
    /// One side did not read, or did not match its record.
    Unread(#[schema(inline)] True),
    /// The values pass the bound, or the file is too large to count its lines.
    TooLarge(#[schema(inline)] True),
}

impl KeptChanges {
    /// The room of the files, which leaves some of [`MAX_KEPT_BYTES`] to what stands around them.
    pub const ROOM: usize = MAX_KEPT_BYTES - 256;

    /// A change whose side before is not known.
    #[must_use]
    pub fn unread() -> Self {
        Self {
            unread: true,
            ..Self::default()
        }
    }

    /// Put in what is kept of the file at `path`, or count the file where its name does not fit.
    pub fn push(&mut self, path: &Path, kept: Result<KeptPart, NotKept>, room: &mut usize) {
        let kept = kept.unwrap_or_else(|not| match not {
            NotKept::Unread => KeptPart::Unread(True),
            NotKept::TooLarge => KeptPart::TooLarge(True),
        });
        let file = path.display().to_string();
        match room.checked_sub(Self::takes(path)) {
            Some(left) => {
                *room = left;
                self.files.push(KeptPath { file, kept });
            }
            None => self.more += 1,
        }
    }

    /// The room that the file at `path` takes beside its values: its name, the names of the parts and the
    /// count of the unknown settings.
    #[must_use]
    pub fn takes(path: &Path) -> usize {
        length_of(&serde_json::Value::from(path.display().to_string())) + 96
    }

    /// The JSON of the change, in at most `most` bytes: where the files do not fit, it counts them.
    #[must_use]
    pub fn into_text(self, most: usize) -> String {
        let text = serde_json::to_string(&self).unwrap_or_default();
        if !text.is_empty() && text.len() <= most {
            return text;
        }
        let more = self.more + self.files.len() as u64;
        format!("{{\"more\":{more}}}")
    }
}

/// How many lines came and went between two texts. A line that is there twice counts twice.
#[must_use]
pub fn kept_lines(before: Option<&[u8]>, after: Option<&[u8]>) -> KeptPart {
    fn lines(side: Option<&[u8]>) -> impl Iterator<Item = &[u8]> {
        side.unwrap_or_default()
            .split_inclusive(|byte| *byte == b'\n')
            .map(|line| line.strip_suffix(b"\n").unwrap_or(line))
    }
    let mut counts: HashMap<&[u8], i64> = HashMap::new();
    for line in lines(after) {
        *counts.entry(line).or_default() += 1;
    }
    for line in lines(before) {
        *counts.entry(line).or_default() -= 1;
    }
    let (mut added, mut removed) = (0, 0);
    for count in counts.into_values() {
        match count > 0 {
            true => added += count.unsigned_abs(),
            false => removed += count.unsigned_abs(),
        }
    }
    KeptPart::Lines { added, removed }
}

/// What the audit keeps of one file of settings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct KeptFile {
    /// Each setting that differs, in the order of the names.
    pub settings: Vec<KeptSetting>,
    /// How many settings differ that this build does not know. Their names can be any text.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub unknown: u64,
}

/// One setting that differs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct KeptSetting {
    /// The dotted name, up to the setting that hides what is below it.
    pub setting: String,
    #[serde(flatten)]
    pub change: KeptChange,
}

/// How a setting differs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum KeptChange {
    /// It changed, and its value is not kept.
    Hidden(#[schema(inline)] True),
    /// A value, where an absent side is `null`: the default applied there.
    Value {
        before: Option<serde_json::Value>,
        after: Option<serde_json::Value>,
    },
    /// The entries that came and went of a list that both sides have. Both are empty where only the
    /// order differs.
    List {
        removed: Vec<serde_json::Value>,
        added: Vec<serde_json::Value>,
    },
}

/// `true`, so a hidden setting reads `"hidden": true`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct True;

impl utoipa::PartialSchema for True {
    fn schema() -> utoipa::openapi::RefOr<utoipa::openapi::schema::Schema> {
        bool::schema()
    }
}

impl utoipa::ToSchema for True {}

impl Serialize for True {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bool(true)
    }
}

impl<'de> Deserialize<'de> for True {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match bool::deserialize(deserializer)? {
            true => Ok(Self),
            false => Err(serde::de::Error::custom("hidden is true or absent")),
        }
    }
}

/// Why there are no values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotKept {
    /// A side does not read, or the file is no file of settings.
    Unread,
    /// The values pass the room that is left.
    TooLarge,
}

#[allow(clippy::trivially_copy_pass_by_ref)] // The shape that serde asks for.
fn is_zero(count: &u64) -> bool {
    *count == 0
}

/// The settings of the file at `path` that differ between its two texts, with the values that the
/// audit keeps, within `room` bytes, which goes down by what they take. `None` is a side that does
/// not have the file.
pub fn kept_values(
    path: &Path,
    before: Option<&[u8]>,
    after: Option<&[u8]>,
    room: &mut usize,
) -> Result<KeptPart, NotKept> {
    // Each side has the types of its file, so no text stands in the place of a number.
    for side in [before, after].into_iter().flatten() {
        let text = std::str::from_utf8(side).map_err(|_| NotKept::Unread)?;
        if !Class::reads(path, text) {
            return Err(NotKept::Unread);
        }
    }
    walked(path, before, after, room)
}

/// [`kept_values`], of texts that no check has seen.
fn walked(
    path: &Path,
    before: Option<&[u8]>,
    after: Option<&[u8]>,
    room: &mut usize,
) -> Result<KeptPart, NotKept> {
    let class = Class::of_file(path).ok_or(NotKept::Unread)?;
    let old = table_of(before)?;
    let new = table_of(after)?;
    let mut found = Found {
        settings: BTreeMap::new(),
        unknown: 0,
        room,
    };
    found.tables(&mut Vec::new(), class, Some(&old), Some(&new))?;
    Ok(KeptPart::Values(KeptFile {
        unknown: found.unknown,
        settings: found
            .settings
            .into_iter()
            .map(|(setting, change)| KeptSetting { setting, change })
            .collect(),
    }))
}

/// The table of a side, where an absent side is an empty one.
fn table_of(side: Option<&[u8]>) -> Result<Table, NotKept> {
    let Some(text) = side else {
        return Ok(Table::new());
    };
    let text = std::str::from_utf8(text).map_err(|_| NotKept::Unread)?;
    toml::from_str(text).map_err(|_| NotKept::Unread)
}

/// The settings that the walk found so far.
struct Found<'r> {
    settings: BTreeMap<String, KeptChange>,
    unknown: u64,
    room: &'r mut usize,
}

impl Found<'_> {
    /// The keys of a table, on the sides that hold it.
    fn tables<'t>(
        &mut self,
        name: &mut Vec<&'t str>,
        class: &'static [(&'static str, Class)],
        before: Option<&'t Table>,
        after: Option<&'t Table>,
    ) -> Result<(), NotKept> {
        let keys: std::collections::BTreeSet<&String> = before
            .into_iter()
            .chain(after)
            .flat_map(Table::keys)
            .collect();
        for key in keys {
            let old = before.and_then(|table| table.get(key));
            let new = after.and_then(|table| table.get(key));
            if same_side(old, new) {
                continue;
            }
            let Some(class) = classes::below(class, key) else {
                self.unknown += 1;
                continue;
            };
            name.push(key.as_str());
            self.setting(name, class, old, new)?;
            name.pop();
        }
        Ok(())
    }

    /// One setting that differs.
    fn setting<'t>(
        &mut self,
        name: &mut Vec<&'t str>,
        class: Class,
        old: Option<&'t Value>,
        new: Option<&'t Value>,
    ) -> Result<(), NotKept> {
        let change = match (class, old, new) {
            (Class::Table(keys), old, new) if is_table(old) && is_table(new) => {
                let before = old.and_then(Value::as_table);
                let after = new.and_then(Value::as_table);
                // A table that holds nothing still means something where one side alone has it.
                let empty = |side: Option<&Table>| side.is_none_or(Table::is_empty);
                if !(empty(before) && empty(after)) {
                    return self.tables(name, keys, before, after);
                }
                KeptChange::Value {
                    before: self.kept(class, old)?,
                    after: self.kept(class, new)?,
                }
            }
            (Class::Hidden, ..) => KeptChange::Hidden(True),
            // An absent list and an empty one can mean two things, so one side alone is a value.
            (_, Some(Value::Array(old)), Some(Value::Array(new))) => {
                let (removed, added) = apart(old, new);
                KeptChange::List {
                    removed: self.each(class, &removed)?,
                    added: self.each(class, &added)?,
                }
            }
            _ => KeptChange::Value {
                before: self.kept(class, old)?,
                after: self.kept(class, new)?,
            },
        };
        let name = name.join(".");
        // The quotes, the colons and the names of the parts.
        self.take(name.len() + 64)?;
        self.settings.insert(name, change);
        Ok(())
    }

    fn each(&mut self, class: Class, items: &[&Value]) -> Result<Vec<serde_json::Value>, NotKept> {
        items.iter().map(|item| self.value(class, item)).collect()
    }

    fn kept(
        &mut self,
        class: Class,
        value: Option<&Value>,
    ) -> Result<Option<serde_json::Value>, NotKept> {
        value.map(|value| self.value(class, value)).transpose()
    }

    /// `value` as the audit keeps it. A part of another kind than its class is hidden.
    fn value(&mut self, class: Class, value: &Value) -> Result<serde_json::Value, NotKept> {
        use serde_json::Value as Json;
        Ok(match (class, value) {
            (Class::Hidden, _) => self.hidden()?,
            (_, Value::Array(items)) => {
                // The brackets and a comma.
                self.take(3)?;
                Json::Array(
                    items
                        .iter()
                        .map(|item| self.value(class, item))
                        .collect::<Result<_, _>>()?,
                )
            }
            (Class::Table(keys), Value::Table(table)) => {
                self.take(3)?;
                let mut kept = serde_json::Map::new();
                for (key, value) in table {
                    // A key that no table holds can be any text, so it says that it is there alone.
                    let Some(class) = classes::below(keys, key) else {
                        self.unknown += 1;
                        continue;
                    };
                    self.take(key.len() + 4)?;
                    kept.insert(key.clone(), self.value(class, value)?);
                }
                Json::Object(kept)
            }
            (Class::Table(_), _) | (_, Value::Table(_)) => self.hidden()?,
            (Class::Plain, value) => {
                let kept = plain(value);
                self.take(length_of(&kept))?;
                kept
            }
            (Class::Shown(show), Value::String(text)) => match show(text) {
                Some(text) => {
                    let kept = Json::String(text);
                    self.take(length_of(&kept))?;
                    kept
                }
                None => self.hidden()?,
            },
            (Class::Shown(_), _) => self.hidden()?,
        })
    }

    fn hidden(&mut self) -> Result<serde_json::Value, NotKept> {
        self.take(16)?;
        Ok(serde_json::json!({"hidden": true}))
    }

    /// Take `bytes` of the room.
    fn take(&mut self, bytes: usize) -> Result<(), NotKept> {
        *self.room = self.room.checked_sub(bytes).ok_or(NotKept::TooLarge)?;
        Ok(())
    }
}

/// A value that is no table and no array, as JSON gives it. A time, and a number that JSON cannot
/// hold, go as their text.
fn plain(value: &Value) -> serde_json::Value {
    use serde_json::Value as Json;
    match value {
        Value::String(text) => Json::String(text.clone()),
        Value::Integer(number) => Json::from(*number),
        Value::Boolean(flag) => Json::Bool(*flag),
        Value::Float(number) => serde_json::Number::from_f64(*number)
            .map_or_else(|| Json::String(value.to_string()), Json::Number),
        other => Json::String(other.to_string()),
    }
}

/// The bytes of `value` in JSON, with a comma.
fn length_of(value: &serde_json::Value) -> usize {
    value.to_string().len() + 1
}

fn same_side(old: Option<&Value>, new: Option<&Value>) -> bool {
    match (old, new) {
        (None, None) => true,
        (Some(old), Some(new)) => crate::changes::same(old, new),
        _ => false,
    }
}

fn is_table(side: Option<&Value>) -> bool {
    side.is_none_or(Value::is_table)
}

/// The items of `old` that `new` does not hold, and the other way round, each as often as it is there
/// more often. They are compared whole, before anything is hidden, so an item whose hidden part alone
/// changed is in both.
fn apart<'t>(old: &'t [Value], new: &'t [Value]) -> (Vec<&'t Value>, Vec<&'t Value>) {
    let mut counts: BTreeMap<String, i64> = BTreeMap::new();
    for item in old {
        *counts.entry(item.to_string()).or_default() += 1;
    }
    for item in new {
        *counts.entry(item.to_string()).or_default() -= 1;
    }
    let mut left = |items: &'t [Value], sign: i64| {
        items
            .iter()
            .filter(|item| match counts.get_mut(&item.to_string()) {
                Some(count) if *count * sign > 0 => {
                    *count -= sign;
                    true
                }
                _ => false,
            })
            .collect::<Vec<_>>()
    };
    (left(old, 1), left(new, -1))
}
