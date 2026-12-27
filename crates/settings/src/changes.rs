//! What one revision changed: each file, and the settings of each.
//!
//! Two pure functions. [`changes_between`] makes the bounded record that the row of a command
//! keeps, and [`file_change`] gives one file with no bound, for the difference of a rollback. The
//! same walk makes both, so a row and a preview never disagree about which settings a file holds.
//!
//! Names go in a change, and values do not. A row stays small, and the difference route gives the
//! values.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use toml::{Table, Value};

use crate::defaults::ConfigFile;
use crate::error::ConfigError;
use crate::file_set::{FileSet, digest_of};
use crate::kept::{KeptChange, KeptPart};
use crate::zones::{self, Part, Placement};

/// One side of a comparison: each file by its digest, and its text where the caller read it.
///
/// [`changes_between`] compares the digests first, and reads the text of a file only where the
/// digests differ. So a side can give the digest of a file alone, as the manifest of a running
/// generation gives it, and [`Side::wanted`] says which texts the comparison reads.
#[derive(Debug, Clone, Default)]
pub struct Side<'a> {
    files: BTreeMap<PathBuf, (Digest, Option<&'a [u8]>)>,
}

type Digest = [u8; 32];

impl<'a> Side<'a> {
    /// A side with no file.
    pub fn new() -> Self {
        Self::default()
    }

    /// Every file of a set, with its digest and its text.
    pub fn of_set(set: &'a FileSet) -> Self {
        let files = set
            .iter()
            .map(|(path, (bytes, _))| (path.clone(), (digest_of(bytes), Some(bytes.as_slice()))))
            .collect();
        Self { files }
    }

    /// Add one file, by its digest, with its text where the caller read it. A path given twice
    /// keeps the last.
    pub fn insert(&mut self, path: PathBuf, digest: [u8; 32], text: Option<&'a [u8]>) {
        self.files.insert(path, (digest, text));
    }

    /// The files of this side whose text [`changes_between`] reads against `other`, and that this
    /// side does not hold: a file of settings whose digest differs, or that `other` does not have.
    /// A file with the same digest on both sides is never in it.
    pub fn wanted(&self, other: &Side<'_>) -> Vec<PathBuf> {
        self.files
            .iter()
            .filter(|(path, (digest, text))| {
                text.is_none()
                    && reads_settings(path)
                    && other
                        .files
                        .get(*path)
                        .is_none_or(|(theirs, _)| theirs != digest)
            })
            .map(|(path, _)| path.clone())
            .collect()
    }
}

/// What changed in the files of one revision: each file, and the settings of each, by name and
/// with no value. At most 64 files, and 32 settings for each file.
//
// Its TOML form, from `Changes::to_text`, is what the ledger keeps:
//
// ```toml
// more = 3
//
// [[files]]
// file = "server.toml"
// change = "replaced"
// settings = ["max_retries", "zones.retry"]
//
// [[files]]
// file = "zones/home-arpa/records.zone"
// change = "replaced"
// ```
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct Changes {
    /// The files that changed, in the order of their paths, at most 64.
    pub files: Vec<FileChange>,
    /// How many files past the first 64 changed. Absent at 0.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub more: u64,
}

/// What changed in one file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct FileChange {
    /// The path in the config root.
    #[schema(value_type = String)]
    pub file: PathBuf,
    /// `added`, `replaced` or `removed`.
    pub change: Change,
    /// The settings that differ, by dotted name, for a file of settings whose texts both read as
    /// TOML. A key inside a setting of transfers over TLS that no file holds there shows by the
    /// setting above it, such as `zones.transfer`. A table that one side alone holds gives its
    /// keys, or its own name where it is empty, because an empty table can mean something, as an
    /// empty `[update.aging]` turns aging on. An empty list means that only comments or the layout
    /// changed. Absent for a master file, for a file whose text did not read, and where the names
    /// did not fit in the row.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub settings: Option<Vec<String>>,
    /// How many settings past the first 32 differ, with each name longer than 256 bytes. Absent
    /// at 0.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub more_settings: u64,
}

/// How a file changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum Change {
    /// The file is new on the side after.
    Added,
    /// Both sides have the file, and its digest differs.
    Replaced,
    /// The file is gone on the side after.
    Removed,
}

#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "the signature that serde's skip_serializing_if calls"
)]
fn is_zero(count: &u64) -> bool {
    *count == 0
}

impl Changes {
    /// How many files a row names. A revision that adds a thousand zones still writes one short
    /// row.
    pub const MAX_FILES: usize = 64;

    /// How many settings a row names for one file.
    pub const MAX_SETTINGS: usize = 32;

    /// The longest name of a setting that a row names, in bytes. A longer one is counted in
    /// `more_settings`, so one refused change with a huge key keeps a short row.
    pub const MAX_NAME_BYTES: usize = 256;

    /// This, with the files alone: no file names its settings. The form that a row keeps where
    /// the names do not fit in it.
    pub fn without_settings(mut self) -> Self {
        for file in &mut self.files {
            file.settings = None;
            file.more_settings = 0;
        }
        self
    }

    /// The TOML form, which `state` keeps as opaque text.
    pub fn to_text(&self) -> Result<String, ConfigError> {
        toml::to_string(self).map_err(|error| {
            ConfigError::invalid(
                Path::new("changes"),
                "changes",
                format!("could not be written down: {error}"),
            )
        })
    }

    /// Read the TOML form back.
    pub fn from_text(text: &str) -> Result<Self, ConfigError> {
        toml::from_str(text).map_err(|error| {
            ConfigError::invalid(
                Path::new("changes"),
                "changes",
                format!("could not be read back: {error}"),
            )
        })
    }
}

/// What changed in one file, from its text before to its text after. `None` is a file that the
/// side does not have. Answers `None` where both texts are the same, or neither side has the file.
///
/// No bound applies: each setting that differs is there.
pub fn file_change(path: &Path, before: Option<&[u8]>, after: Option<&[u8]>) -> Option<FileChange> {
    if before.is_some() && before == after {
        return None;
    }
    change_of(path, before.map(Some), after.map(Some))
}

/// The bounded record of a row: the files whose digests differ, each as [`file_change`] gives it.
///
/// A file whose digest is the same on both sides is skipped, and its text is never read. A file
/// of settings that differs and whose text a side does not hold gives no `settings`.
pub fn changes_between(before: &Side<'_>, after: &Side<'_>) -> Changes {
    let paths: BTreeSet<&PathBuf> = before.files.keys().chain(after.files.keys()).collect();
    let mut changes = Changes::default();
    for path in paths {
        let old = before.files.get(path);
        let new = after.files.get(path);
        if let (Some((old, _)), Some((new, _))) = (old, new)
            && old == new
        {
            continue;
        }
        if changes.files.len() == Changes::MAX_FILES {
            changes.more += 1;
            continue;
        }
        let Some(mut file) =
            change_of(path, old.map(|(_, text)| *text), new.map(|(_, text)| *text))
        else {
            continue;
        };
        if let Some(settings) = &mut file.settings {
            // A name past the bound is dropped and counted, not cut: a cut name names no
            // setting, and the difference of a rollback gives it whole.
            let named = settings.len();
            settings.retain(|name| name.len() <= Changes::MAX_NAME_BYTES);
            let long = named - settings.len();
            let over = settings.len().saturating_sub(Changes::MAX_SETTINGS);
            settings.truncate(Changes::MAX_SETTINGS);
            file.more_settings = (long + over) as u64;
        }
        changes.files.push(file);
    }
    changes
}

/// The change of one file, where the outer `None` is a file that the side does not have, and the
/// inner `None` a file whose text the caller did not read.
fn change_of(
    path: &Path,
    before: Option<Option<&[u8]>>,
    after: Option<Option<&[u8]>>,
) -> Option<FileChange> {
    let change = match (before, after) {
        (None, None) => return None,
        (None, Some(_)) => Change::Added,
        (Some(_), Some(_)) => Change::Replaced,
        (Some(_), None) => Change::Removed,
    };
    let unread = path == Path::new(crate::sign_in::FILE)
        && !(sign_in_reads(before.flatten()) && sign_in_reads(after.flatten()));
    let settings = if reads_settings(path) && !unread {
        settings_between(before, after)
    } else {
        None
    };
    Some(FileChange {
        file: path.to_path_buf(),
        change,
        settings,
        more_settings: 0,
    })
}

/// Whether `config` reads this file as settings: one of the files at the top of the config root,
/// or the `zone.toml` of a zone. A master file holds records, not settings, and the difference of a
/// rollback reads none.
pub fn reads_settings(path: &Path) -> bool {
    let top = ConfigFile::ALL
        .iter()
        .any(|file| path == Path::new(file.name()));
    top || matches!(
        zones::placement_of(path),
        Ok(Placement::Part(_, Part::Meta))
    )
}

/// One setting that differs between two texts of a file, with the value of each side as JSON.
/// `None` is a side that does not hold the setting, where its default applies.
#[derive(Debug, Clone, PartialEq)]
pub struct SettingValues {
    /// The dotted name, as [`FileChange::settings`] gives it.
    pub setting: String,
    pub before: Option<serde_json::Value>,
    pub after: Option<serde_json::Value>,
}

/// The settings that differ in one file of settings, with their values, from the same walk as
/// [`file_change`], so the two name the same settings. No bound applies. `None` for a file that
/// is not settings ([`reads_settings`]) and where a text that a side holds does not read as TOML.
///
/// A value goes as JSON goes: a table as an object, so an array of tables as its whole array, and
/// an empty table that one side alone holds as `{}`. A date and time goes as its TOML text, as the
/// reads of the settings give it, and so does a float that JSON cannot hold, such as `nan`.
pub fn setting_values(
    path: &Path,
    before: Option<&[u8]>,
    after: Option<&[u8]>,
) -> Option<Vec<SettingValues>> {
    if !reads_settings(path) {
        return None;
    }
    if path == Path::new(crate::sign_in::FILE) {
        return sign_in_values(before, after);
    }
    differing(before.map(Some), after.map(Some), |found| {
        found
            .into_iter()
            .map(|one| SettingValues {
                setting: one.name,
                before: one.before.as_deref().map(json_of),
                after: one.after.as_deref().map(json_of),
            })
            .collect()
    })
}

/// The words in the place of a value that the audit keeps for nobody.
const NOT_SHOWN: &str = "a value that is not shown";

/// Whether a side of `sign-in.toml` is absent or passes the check of the file. A file of that name from a
/// build that did not read it can hold any text, so not even the names of its keys show.
fn sign_in_reads(side: Option<&[u8]>) -> bool {
    side.is_none_or(|text| {
        std::str::from_utf8(text).is_ok_and(|text| {
            crate::sign_in::from_text(text, Path::new(crate::sign_in::FILE)).is_ok()
        })
    })
}

/// [`setting_values`] of `sign-in.toml`, by the classes of the audit: somebody can paste a secret into any
/// of its keys, and a rollback shows its difference before anybody asks for the right to do it.
fn sign_in_values(before: Option<&[u8]>, after: Option<&[u8]>) -> Option<Vec<SettingValues>> {
    if !(sign_in_reads(before) && sign_in_reads(after)) {
        return None;
    }
    let path = Path::new(crate::sign_in::FILE);
    let kept = |before, after| {
        // The two texts bound what the values take.
        let mut room = usize::MAX;
        match crate::kept::kept_values(path, before, after, &mut room) {
            Ok(KeptPart::Values(file)) => Some(file.settings),
            _ => None,
        }
    };
    // Each side against no file, so a list shows whole and not what came and went.
    let side = |text| -> Option<BTreeMap<String, serde_json::Value>> {
        let settings = kept(None, text)?.into_iter();
        let shown = settings.filter_map(|one| {
            let value = match one.change {
                KeptChange::Value { after, .. } => words_for_hidden(after?),
                KeptChange::Hidden(_) | KeptChange::List { .. } => NOT_SHOWN.into(),
            };
            Some((one.setting, value))
        });
        Some(shown.collect())
    };
    let (mut old, mut new) = (side(before)?, side(after)?);
    let differ = kept(before, after)?.into_iter();
    let values = differ.map(|one| SettingValues {
        before: old.remove(&one.setting),
        after: new.remove(&one.setting),
        setting: one.setting,
    });
    Some(values.collect())
}

/// `value` with [`NOT_SHOWN`] in the place of each part that the audit marks as hidden.
fn words_for_hidden(value: serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Array(items) => items.into_iter().map(words_for_hidden).collect(),
        serde_json::Value::Object(_) => NOT_SHOWN.into(),
        other => other,
    }
}

/// The settings that differ between two texts, where a present side holds a text that reads as a
/// TOML table. An absent side is an empty table.
fn settings_between(
    before: Option<Option<&[u8]>>,
    after: Option<Option<&[u8]>>,
) -> Option<Vec<String>> {
    differing(before, after, |found| {
        found.into_iter().map(|one| one.name).collect()
    })
}

/// A setting that differs: the keys of its name as the tables hold them, and its value on each
/// side that holds it. The keys go whole to the rule of a history, so it never reads a name back.
type Differing<'t> = (Vec<&'t str>, Option<&'t Value>, Option<&'t Value>);

/// `then` of the settings that differ between two texts, where a present side holds a text that
/// reads as a TOML table, and `None` where one does not. An absent side is an empty table.
///
/// Each setting goes to `then` as a history shows it ([`crate::xot_input::shown`]), so neither a
/// row nor the values of a revision repeat a value of transfers over TLS that does not decode, a
/// TSIG key name of a rule, or a key inside such a setting that no file holds. Two names that
/// show as one go as one.
fn differing<R>(
    before: Option<Option<&[u8]>>,
    after: Option<Option<&[u8]>>,
    then: impl FnOnce(Vec<crate::xot_input::Shown<'_>>) -> R,
) -> Option<R> {
    let empty = Table::new();
    let old = table_of(before)?;
    let new = table_of(after)?;
    let mut found = Vec::new();
    walk(
        &[],
        Some(old.as_ref().unwrap_or(&empty)),
        Some(new.as_ref().unwrap_or(&empty)),
        &mut found,
    );
    let mut shown: Vec<crate::xot_input::Shown<'_>> = Vec::with_capacity(found.len());
    let mut at: BTreeMap<String, usize> = BTreeMap::new();
    for (keys, old, new) in found {
        let one = crate::xot_input::shown(&keys, old, new);
        match at.get(&one.name).and_then(|index| shown.get_mut(*index)) {
            // Only two hidden names show as one, so the one that shows holds each side that
            // either holds.
            Some(held) => {
                held.before = held.before.take().or(one.before);
                held.after = held.after.take().or(one.after);
            }
            None => {
                at.insert(one.name.clone(), shown.len());
                shown.push(one);
            }
        }
    }
    Some(then(shown))
}

/// `Some(None)` for an absent side, `Some(Some(table))` for a text that reads, and `None` for a
/// text that does not read or that the caller did not read.
fn table_of(side: Option<Option<&[u8]>>) -> Option<Option<Table>> {
    match side {
        None => Some(None),
        Some(text) => {
            let text = std::str::from_utf8(text?).ok()?;
            Some(Some(toml::from_str::<Table>(text).ok()?))
        }
    }
}

/// The settings under `prefix` whose values differ: a table goes into its keys, and every other
/// value by equality. So an array of tables goes by its name alone. A table that one side alone
/// holds names its leaves, or its own name where it has none. A table against a value of another
/// kind goes by its name.
fn walk<'t>(
    prefix: &[&'t str],
    before: Option<&'t Table>,
    after: Option<&'t Table>,
    found: &mut Vec<Differing<'t>>,
) {
    let keys: BTreeSet<&String> = before
        .into_iter()
        .chain(after)
        .flat_map(Table::keys)
        .collect();
    for key in keys {
        let mut name = prefix.to_vec();
        name.push(key.as_str());
        let old = before.and_then(|table| table.get(key));
        let new = after.and_then(|table| table.get(key));
        match (old, new) {
            (Some(Value::Table(old)), Some(Value::Table(new))) => {
                walk(&name, Some(old), Some(new), found);
            }
            // A table on one side only names its leaves, and its own name where it holds none:
            // the presence of an empty table means something, as an empty `[update.aging]`
            // turns aging on.
            (Some(Value::Table(_)), None) | (None, Some(Value::Table(_))) => {
                alone(name, old, new, found);
            }
            (Some(old), Some(new)) if same(old, new) => {}
            _ => found.push((name, old, new)),
        }
    }
}

/// The walk into a table that one side alone holds, which names the table itself where it adds no
/// leaf.
fn alone<'t>(
    name: Vec<&'t str>,
    before: Option<&'t Value>,
    after: Option<&'t Value>,
    found: &mut Vec<Differing<'t>>,
) {
    let named = found.len();
    walk(
        &name,
        before.and_then(Value::as_table),
        after.and_then(Value::as_table),
        found,
    );
    if found.len() == named {
        found.push((name, before, after));
    }
}

/// A TOML value as JSON. A date and time, and a float that JSON cannot hold, go as their TOML text.
fn json_of(value: &Value) -> serde_json::Value {
    use serde_json::Value as Json;
    match value {
        Value::String(text) => Json::String(text.clone()),
        Value::Integer(number) => Json::from(*number),
        Value::Float(number) => serde_json::Number::from_f64(*number)
            .map_or_else(|| Json::String(value.to_string()), Json::Number),
        Value::Boolean(flag) => Json::Bool(*flag),
        Value::Datetime(moment) => Json::String(moment.to_string()),
        Value::Array(items) => Json::Array(items.iter().map(json_of).collect()),
        Value::Table(table) => Json::Object(
            table
                .iter()
                .map(|(key, value)| (key.clone(), json_of(value)))
                .collect(),
        ),
    }
}

/// Equality of two values, where a NaN is the same as a NaN: `x = nan` on both sides is no change.
pub(crate) fn same(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Float(a), Value::Float(b)) => a == b || (a.is_nan() && b.is_nan()),
        (Value::Array(a), Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(a, b)| same(a, b))
        }
        (Value::Table(a), Value::Table(b)) => {
            a.len() == b.len()
                && a.iter()
                    .all(|(key, a)| b.get(key).is_some_and(|b| same(a, b)))
        }
        _ => a == b,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::file_set::Scope;

    fn side<'a>(files: &[(&str, &'a str)]) -> Side<'a> {
        let mut side = Side::new();
        for (path, text) in files {
            side.insert(
                PathBuf::from(path),
                digest_of(text.as_bytes()),
                Some(text.as_bytes()),
            );
        }
        side
    }

    fn settings(file: &FileChange) -> Vec<&str> {
        file.settings
            .as_ref()
            .expect("settings")
            .iter()
            .map(String::as_str)
            .collect()
    }

    fn one(before: &[(&str, &str)], after: &[(&str, &str)]) -> FileChange {
        let changes = changes_between(&side(before), &side(after));
        assert_eq!(changes.more, 0);
        let [file] = <[FileChange; 1]>::try_from(changes.files).expect("one file");
        file
    }

    #[test]
    fn one_setting_gives_its_name() {
        let file = one(
            &[("server.toml", "max_retries = 2\n")],
            &[("server.toml", "max_retries = 4\n")],
        );
        assert_eq!(file.file, PathBuf::from("server.toml"));
        assert_eq!(file.change, Change::Replaced);
        assert_eq!(settings(&file), ["max_retries"]);
        assert_eq!(file.more_settings, 0);
    }

    #[test]
    fn a_key_of_a_table_goes_by_its_dotted_name() {
        let file = one(
            &[("server.toml", "[zones]\nretry = 1\nkeep = 2\n")],
            &[("server.toml", "[zones]\nretry = 5\nkeep = 2\n")],
        );
        assert_eq!(settings(&file), ["zones.retry"]);
    }

    #[test]
    fn an_added_array_of_tables_goes_by_its_name() {
        let before = "[[forward]]\nzone = \"a.example\"\n";
        let after = "[[forward]]\nzone = \"a.example\"\n\n[[forward]]\nzone = \"b.example\"\n";
        let file = one(&[("server.toml", before)], &[("server.toml", after)]);
        assert_eq!(settings(&file), ["forward"]);
    }

    #[test]
    fn a_comment_alone_gives_an_empty_list() {
        let file = one(
            &[("server.toml", "max_retries = 2\n")],
            &[("server.toml", "# two is enough\nmax_retries = 2\n")],
        );
        assert_eq!(file.change, Change::Replaced);
        assert_eq!(file.settings, Some(vec![]));
    }

    #[test]
    fn the_order_of_keys_is_not_a_change() {
        let file = one(
            &[("node.toml", "a = 1\nb = \"x\"\n[t]\nc = [1, 2]\nd = true\n")],
            &[("node.toml", "b = \"x\"\na = 1\n[t]\nd = true\nc = [1, 2]\n")],
        );
        assert_eq!(file.settings, Some(vec![]));
    }

    #[test]
    fn a_new_file_names_each_key_it_holds() {
        let clients = "[[client]]\nname = \"tv\"\n\n[[group]]\nname = \"kids\"\n";
        let file = one(&[], &[("clients.toml", clients)]);
        assert_eq!(file.file, PathBuf::from("clients.toml"));
        assert_eq!(file.change, Change::Added);
        assert_eq!(settings(&file), ["client", "group"]);
    }

    #[test]
    fn a_removed_file_names_each_key_it_held() {
        let blocking =
            "refresh_hours = 24\n\n[[source]]\nid = \"ads\"\n\n[groups]\nkids = [\"ads\"]\n";
        let file = one(&[("blocking.toml", blocking)], &[]);
        assert_eq!(file.change, Change::Removed);
        assert_eq!(settings(&file), ["groups.kids", "refresh_hours", "source"]);
    }

    #[test]
    fn a_master_file_has_no_settings() {
        let file = one(
            &[("zones/home-arpa/records.zone", "a 300 IN A 192.0.2.1\n")],
            &[("zones/home-arpa/records.zone", "a 300 IN A 192.0.2.2\n")],
        );
        assert_eq!(file.change, Change::Replaced);
        assert_eq!(file.settings, None);
    }

    #[test]
    fn the_zone_toml_of_a_zone_names_its_settings() {
        let file = one(
            &[(
                "zones/home-arpa/zone.toml",
                "apex = \"home.arpa\"\nttl = 300\n",
            )],
            &[(
                "zones/home-arpa/zone.toml",
                "apex = \"home.arpa\"\nttl = 600\n",
            )],
        );
        assert_eq!(settings(&file), ["ttl"]);
        // Control: a file of the same name outside a zone directory is not read as settings.
        let file = one(
            &[("notes/zone.toml", "ttl = 300\n")],
            &[("notes/zone.toml", "ttl = 600\n")],
        );
        assert_eq!(file.settings, None);
    }

    fn forty(value: u32) -> String {
        (0..40).map(|i| format!("s{i:02} = {value}\n")).collect()
    }

    #[test]
    fn the_bound_keeps_32_settings_and_counts_the_rest() {
        let (before, after) = (forty(1), forty(2));
        let file = one(&[("server.toml", &before)], &[("server.toml", &after)]);
        let expected: Vec<String> = (0..32).map(|i| format!("s{i:02}")).collect();
        assert_eq!(file.settings, Some(expected));
        assert_eq!(file.more_settings, 8);
    }

    /// A name past 256 bytes is dropped and counted, and the bound of 32 counts what stays: a
    /// name of 256 bytes is kept whole. `file_change` keeps the long name.
    #[test]
    fn a_long_name_is_counted_and_not_kept() {
        let long = "k".repeat(Changes::MAX_NAME_BYTES + 1);
        let edge = "e".repeat(Changes::MAX_NAME_BYTES);
        let text =
            |value: u32| format!("{long} = {value}\n{edge} = {value}\nmax_retries = {value}\n");
        let (before, after) = (text(1), text(2));
        let file = one(&[("server.toml", &before)], &[("server.toml", &after)]);
        assert_eq!(settings(&file), [edge.as_str(), "max_retries"]);
        assert_eq!(file.more_settings, 1);
        let whole = file_change(
            Path::new("server.toml"),
            Some(before.as_bytes()),
            Some(after.as_bytes()),
        )
        .expect("a change");
        assert!(whole.settings.expect("settings").contains(&long));

        // 40 short names and one long one: 32 kept, 8 over and 1 long.
        let (before, after) = (
            forty(1) + &format!("{long} = 1\n"),
            forty(2) + &format!("{long} = 2\n"),
        );
        let file = one(&[("server.toml", &before)], &[("server.toml", &after)]);
        assert_eq!(file.settings.as_ref().map(Vec::len), Some(32));
        assert_eq!(file.more_settings, 9);
    }

    #[test]
    fn file_change_has_no_bound_of_settings() {
        let (before, after) = (forty(1), forty(2));
        let file = file_change(
            Path::new("server.toml"),
            Some(before.as_bytes()),
            Some(after.as_bytes()),
        )
        .expect("a change");
        let expected: Vec<String> = (0..40).map(|i| format!("s{i:02}")).collect();
        assert_eq!(file.settings, Some(expected));
        assert_eq!(file.more_settings, 0);
    }

    #[test]
    fn the_bound_keeps_64_files_and_counts_the_rest() {
        let paths: Vec<String> = (0..70)
            .map(|i| format!("zones/z{i:02}/records.zone"))
            .collect();
        let after: Vec<(&str, &str)> = paths.iter().map(|path| (path.as_str(), "x")).collect();
        let changes = changes_between(&Side::new(), &side(&after));
        assert_eq!(changes.files.len(), 64);
        assert_eq!(changes.more, 6);
        assert_eq!(
            changes.files[0].file,
            PathBuf::from("zones/z00/records.zone")
        );
        assert_eq!(
            changes.files[63].file,
            PathBuf::from("zones/z63/records.zone")
        );
    }

    #[test]
    fn the_same_set_on_both_sides_gives_no_file() {
        let files = [
            ("server.toml", "max_retries = 2\n"),
            ("zones/a/records.zone", "x"),
        ];
        assert_eq!(
            changes_between(&side(&files), &side(&files)),
            Changes::default()
        );
        assert_eq!(
            file_change(Path::new("server.toml"), Some(b"a = 1"), Some(b"a = 1")),
            None
        );
    }

    #[test]
    fn a_file_with_the_same_digest_is_not_read() {
        let server = "max_retries = 2\n";
        let mut before = Side::new();
        // The running side gives `node.toml` by its digest alone, as a manifest does.
        before.insert(
            PathBuf::from("node.toml"),
            digest_of(b"workers = 2\n"),
            None,
        );
        before.insert(
            PathBuf::from("server.toml"),
            digest_of(server.as_bytes()),
            Some(server.as_bytes()),
        );
        let after = side(&[
            ("node.toml", "workers = 2\n"),
            ("server.toml", "max_retries = 4\n"),
        ]);

        assert_eq!(before.wanted(&after), Vec::<PathBuf>::new());
        let changes = changes_between(&before, &after);
        assert_eq!(changes.files.len(), 1);
        assert_eq!(changes.files[0].file, PathBuf::from("server.toml"));
        assert_eq!(settings(&changes.files[0]), ["max_retries"]);

        // Control: where the digest of `node.toml` differs, its text is wanted, and without it the
        // file is there with no settings.
        let after = side(&[("node.toml", "workers = 4\n"), ("server.toml", server)]);
        assert_eq!(before.wanted(&after), vec![PathBuf::from("node.toml")]);
        let file = changes_between(&before, &after).files;
        assert_eq!(file.len(), 1);
        assert_eq!(file[0].file, PathBuf::from("node.toml"));
        assert_eq!(file[0].change, Change::Replaced);
        assert_eq!(file[0].settings, None);
    }

    #[test]
    fn a_master_file_is_never_wanted() {
        let mut before = Side::new();
        before.insert(
            PathBuf::from("zones/a/records.zone"),
            digest_of(b"old"),
            None,
        );
        before.insert(PathBuf::from("server.toml"), digest_of(b"a = 1"), None);
        let after = side(&[("zones/a/records.zone", "new")]);
        // `server.toml` is gone on the other side, so its text names what it held.
        assert_eq!(before.wanted(&after), vec![PathBuf::from("server.toml")]);
    }

    #[test]
    fn a_text_that_is_not_toml_gives_no_settings() {
        let file = one(
            &[("server.toml", "max_retries = 2\n")],
            &[("server.toml", "max_retries = = 4\n")],
        );
        assert_eq!(file.change, Change::Replaced);
        assert_eq!(file.settings, None);
        let file = file_change(
            Path::new("server.toml"),
            Some(b"a = 1"),
            Some(&[0xff, 0xfe]),
        )
        .expect("a change");
        assert_eq!(file.settings, None);
    }

    #[test]
    fn a_key_nested_past_the_depth_of_the_reader_gives_no_settings() {
        // The walk recurses once per table. The TOML reader refuses a nesting this deep, so the
        // walk never meets it, and the file is there with no settings rather than a stack overflow.
        let mut before = String::from("[a");
        for _ in 0..200_000 {
            before.push_str(".a");
        }
        before.push_str("]\nx = 1\n");
        let after = before.replace("x = 1", "x = 2");
        let file = file_change(
            Path::new("server.toml"),
            Some(before.as_bytes()),
            Some(after.as_bytes()),
        )
        .expect("a change");
        assert_eq!(file.change, Change::Replaced);
        assert_eq!(file.settings, None);
    }

    const ZONE: &str = "zones/home-arpa/zone.toml";
    const ALLOW: &str = "apex = \"home.arpa\"\n\n[[update.allow]]\nkey = \"dhcp\"\n";

    #[test]
    fn an_added_empty_table_goes_by_its_own_name() {
        let aging = format!("{ALLOW}\n[update.aging]\n");
        let file = one(&[(ZONE, ALLOW)], &[(ZONE, &aging)]);
        assert_eq!(settings(&file), ["update.aging"]);
        // The same table taken away again.
        let file = one(&[(ZONE, &aging)], &[(ZONE, ALLOW)]);
        assert_eq!(settings(&file), ["update.aging"]);

        // Control: a table with a key names the key, not the table.
        let refresh = format!("{ALLOW}\n[update.aging]\nrefresh_interval = \"7d\"\n");
        let file = one(&[(ZONE, ALLOW)], &[(ZONE, &refresh)]);
        assert_eq!(settings(&file), ["update.aging.refresh_interval"]);

        // An empty `[update]`, which a stub refuses, is a change too.
        let apex = "apex = \"home.arpa\"\n";
        let update = format!("{apex}\n[update]\n");
        let file = one(&[(ZONE, apex)], &[(ZONE, &update)]);
        assert_eq!(settings(&file), ["update"]);
    }

    #[test]
    fn a_dotted_key_and_a_table_are_the_same_setting() {
        let file = one(
            &[("server.toml", "zones.retry = 1\n")],
            &[("server.toml", "[zones]\nretry = 1\n")],
        );
        assert_eq!(file.settings, Some(vec![]));
    }

    #[test]
    fn a_key_moved_between_tables_gives_both_names() {
        let file = one(
            &[("server.toml", "[a]\nx = 1\n\n[b]\ny = 2\n")],
            &[("server.toml", "[a]\n\n[b]\nx = 1\ny = 2\n")],
        );
        assert_eq!(settings(&file), ["a.x", "b.x"]);
    }

    fn settings_of(count: usize) -> Changes {
        let (before, after): (String, String) = (0..count)
            .map(|i| (format!("s{i:02} = 1\n"), format!("s{i:02} = 2\n")))
            .unzip();
        changes_between(
            &side(&[("server.toml", &before)]),
            &side(&[("server.toml", &after)]),
        )
    }

    #[test]
    fn the_bound_of_settings_starts_past_32() {
        let at = settings_of(32);
        assert_eq!(at.files[0].settings.as_ref().map(Vec::len), Some(32));
        assert_eq!(at.files[0].more_settings, 0);
        assert!(!at.to_text().expect("written").contains("more_settings"));
        let past = settings_of(33);
        assert_eq!(past.files[0].settings.as_ref().map(Vec::len), Some(32));
        assert_eq!(past.files[0].more_settings, 1);
    }

    fn files_of(count: usize) -> Changes {
        let paths: Vec<String> = (0..count)
            .map(|i| format!("zones/z{i:02}/records.zone"))
            .collect();
        let after: Vec<(&str, &str)> = paths.iter().map(|path| (path.as_str(), "x")).collect();
        changes_between(&Side::new(), &side(&after))
    }

    #[test]
    fn the_bound_of_files_starts_past_64() {
        let at = files_of(64);
        assert_eq!((at.files.len(), at.more), (64, 0));
        assert!(!at.to_text().expect("written").contains("more ="));
        let past = files_of(65);
        assert_eq!((past.files.len(), past.more), (64, 1));
    }

    #[test]
    fn names_with_quotes_and_dots_come_back_from_the_toml_form() {
        let before = "[zones.\"home.arpa\"]\nttl = 1\n\n[odd]\n\"it's \\\"x\\\"\" = 1\n";
        let after = "[zones.\"home.arpa\"]\nttl = 2\n\n[odd]\n\"it's \\\"x\\\"\" = 2\n";
        let changes = changes_between(
            &side(&[("server.toml", before)]),
            &side(&[("server.toml", after)]),
        );
        assert_eq!(
            settings(&changes.files[0]),
            ["odd.\"it's \\\"x\\\"\"", "zones.\"home.arpa\".ttl"]
        );
        let text = changes.to_text().expect("written");
        assert_eq!(Changes::from_text(&text).expect("read back"), changes);
    }

    #[test]
    fn a_key_that_is_not_bare_is_quoted() {
        let file = one(
            &[("server.toml", "[zones.\"home.arpa\"]\nttl = 1\n")],
            &[("server.toml", "[zones.\"home.arpa\"]\nttl = 2\n")],
        );
        assert_eq!(settings(&file), ["zones.\"home.arpa\".ttl"]);
    }

    #[test]
    fn a_table_that_becomes_a_value_goes_by_its_name() {
        let file = one(
            &[("server.toml", "[zones]\nretry = 1\n")],
            &[("server.toml", "zones = 3\n")],
        );
        assert_eq!(settings(&file), ["zones"]);
    }

    #[test]
    fn a_nan_on_both_sides_is_no_change() {
        let file = one(
            &[("server.toml", "x = nan\ny = [nan]\nz = 1\n")],
            &[("server.toml", "x = nan\ny = [nan]\nz = 2\n")],
        );
        assert_eq!(settings(&file), ["z"]);
    }

    #[test]
    fn of_set_gives_each_file_of_a_set() {
        let mut set = FileSet::new();
        set.insert(
            PathBuf::from("server.toml"),
            (b"max_retries = 4\n".to_vec(), Scope::Shared),
        );
        let before = side(&[("server.toml", "max_retries = 2\n")]);
        let changes = changes_between(&before, &Side::of_set(&set));
        assert_eq!(settings(&changes.files[0]), ["max_retries"]);
    }

    #[test]
    fn the_toml_form_is_the_one_the_row_keeps() {
        let changes = Changes {
            files: vec![
                FileChange {
                    file: PathBuf::from("server.toml"),
                    change: Change::Replaced,
                    settings: Some(vec!["max_retries".into(), "zones.retry".into()]),
                    more_settings: 0,
                },
                FileChange {
                    file: PathBuf::from("zones/home-arpa/records.zone"),
                    change: Change::Replaced,
                    settings: None,
                    more_settings: 0,
                },
                FileChange {
                    file: PathBuf::from("clients.toml"),
                    change: Change::Added,
                    settings: Some(vec![]),
                    more_settings: 3,
                },
            ],
            more: 2,
        };
        let text = changes.to_text().expect("written");
        assert_eq!(
            text,
            "more = 2\n\
             \n\
             [[files]]\n\
             file = \"server.toml\"\n\
             change = \"replaced\"\n\
             settings = [\"max_retries\", \"zones.retry\"]\n\
             \n\
             [[files]]\n\
             file = \"zones/home-arpa/records.zone\"\n\
             change = \"replaced\"\n\
             \n\
             [[files]]\n\
             file = \"clients.toml\"\n\
             change = \"added\"\n\
             settings = []\n\
             more_settings = 3\n"
        );
        assert_eq!(Changes::from_text(&text).expect("read back"), changes);
    }

    #[test]
    fn the_toml_form_leaves_out_the_counts_at_zero() {
        assert_eq!(
            Changes::default().to_text().expect("written"),
            "files = []\n"
        );
        let read = Changes::from_text("[[files]]\nfile = \"node.toml\"\nchange = \"removed\"\n")
            .expect("read");
        assert_eq!(read.more, 0);
        assert_eq!(read.files[0].change, Change::Removed);
        assert_eq!(read.files[0].settings, None);
        assert_eq!(read.files[0].more_settings, 0);
        let error = Changes::from_text("[[files]]\nfile = \"a\"\nchange = \"moved\"\n")
            .expect_err("not a change");
        assert_eq!(error.setting.as_deref(), Some("changes"));
        assert!(
            error.problem.starts_with("could not be read back"),
            "{}",
            error.problem
        );
    }

    /// The values of `setting_values` for one file, as `(name, before, after)` in JSON.
    fn values(
        path: &str,
        before: &str,
        after: &str,
    ) -> Vec<(String, Option<serde_json::Value>, Option<serde_json::Value>)> {
        setting_values(
            Path::new(path),
            Some(before.as_bytes()),
            Some(after.as_bytes()),
        )
        .expect("settings")
        .into_iter()
        .map(|one| (one.setting, one.before, one.after))
        .collect()
    }

    /// Each setting gives the value of each side as JSON: a key of a table by its dotted name, an
    /// array of tables whole, an empty table that one side alone holds as `{}`, and a date and
    /// time and a float that JSON cannot hold as their TOML text. A side that does not hold a
    /// setting gives no value.
    #[test]
    fn setting_values_gives_each_value_of_each_side() {
        use serde_json::json;
        let before = "max_retries = 2\n[zones]\nretry = 1\n[[forward]]\nzone = \"a.test\"\n";
        let after = "max_retries = 4\nrebind_allow = [\"nas.example.com\"]\n[zones]\nretry = 3\n";
        assert_eq!(
            values("server.toml", before, after),
            [
                ("forward".into(), Some(json!([{"zone": "a.test"}])), None),
                ("max_retries".into(), Some(json!(2)), Some(json!(4))),
                (
                    "rebind_allow".into(),
                    None,
                    Some(json!(["nas.example.com"]))
                ),
                ("zones.retry".into(), Some(json!(1)), Some(json!(3))),
            ]
        );
        let meta = "name = \"a.test\"\n";
        assert_eq!(
            values(
                "zones/a/zone.toml",
                meta,
                &format!("{meta}[update.aging]\n")
            ),
            [("update.aging".into(), None, Some(json!({})))]
        );
        assert_eq!(
            values("server.toml", "at = 2026-10-01T18:00:00Z\n", "at = nan\n"),
            [(
                "at".into(),
                Some(json!("2026-10-01T18:00:00Z")),
                Some(json!("nan"))
            )]
        );
    }

    /// `setting_values` names the settings that `file_change` names, for each case of the table
    /// of the tests. It gives none for a master file and for a text that does not read.
    #[test]
    fn setting_values_names_what_file_change_names() {
        let cases: [(&str, Option<&str>, Option<&str>); 5] = [
            (
                "server.toml",
                Some("max_retries = 2\n"),
                Some("max_retries = 4\n# c\n"),
            ),
            (
                "server.toml",
                Some("[zones]\nretry = 1\n"),
                Some("zones.retry = 2\nx = 1\n"),
            ),
            (
                "clients.toml",
                None,
                Some("[[client]]\nname = \"a\"\n[[group]]\nname = \"g\"\n"),
            ),
            ("blocking.toml", Some("refresh_hours = 3\n"), None),
            (
                "zones/a/zone.toml",
                Some("a = 1\n"),
                Some("a = 1\n# moved\n"),
            ),
        ];
        for (path, before, after) in cases {
            let path = Path::new(path);
            let before = before.map(str::as_bytes);
            let after = after.map(str::as_bytes);
            let named: Vec<String> = setting_values(path, before, after)
                .unwrap()
                .into_iter()
                .map(|one| one.setting)
                .collect();
            assert_eq!(
                Some(named),
                file_change(path, before, after).unwrap().settings,
                "{path:?}"
            );
        }
        let zone = Path::new("zones/a/records.zone");
        assert_eq!(setting_values(zone, Some(b"a"), Some(b"b")), None);
        assert_eq!(
            setting_values(Path::new("server.toml"), Some(b"x = ["), Some(b"x = 1")),
            None
        );
    }

    /// The preview of a rollback shows of `sign-in.toml` what the audit keeps, on both sides. A file
    /// that its check refuses shows no name either, in the preview or in the history. Breaks: the values
    /// as they are; the names of a file from before the file had rules; what came and went of a list in
    /// place of the list.
    #[test]
    fn the_values_of_the_sign_in_file_are_those_of_the_audit() {
        use serde_json::json;
        let path = Path::new(crate::sign_in::FILE);
        let file = |host: &str, scopes: &str| {
            format!(
                "outside_login_days = 7\n[oidc]\nname = \"hunter2-name\"\n\
                 issuer = \"https://{host}\"\nclient_id = \"hunter2-id-{host}\"\n\
                 client_auth = \"basic\"\nscopes = {scopes}\n"
            )
        };
        let old = file("login.example.com/hunter2-path", "[\"openid\", \"email\"]");
        let new = file("login.example.net", "[\"openid\", \"hunter2-scope\"]");
        let hidden = || Some(json!(NOT_SHOWN));
        let differ = setting_values(path, Some(old.as_bytes()), Some(new.as_bytes())).unwrap();
        let differ: Vec<_> = differ
            .into_iter()
            .map(|one| (one.setting, one.before, one.after))
            .collect();
        assert_eq!(
            differ,
            [
                ("oidc.client_id".into(), hidden(), hidden()),
                (
                    "oidc.issuer".into(),
                    hidden(),
                    Some(json!("https://login.example.net"))
                ),
                (
                    "oidc.scopes".into(),
                    Some(json!(["openid", "email"])),
                    Some(json!(["openid", NOT_SHOWN]))
                ),
            ]
        );
        // A side without the file gives no value, and the names are those of the history.
        for (before, after) in [
            (Some(&old), None),
            (None, Some(&new)),
            (Some(&old), Some(&new)),
        ] {
            let (before, after) = (
                before.map(|text| text.as_bytes()),
                after.map(|text| text.as_bytes()),
            );
            let values = setting_values(path, before, after).unwrap();
            assert!(!format!("{values:?}").contains("hunter2"), "{values:?}");
            for one in &values {
                assert_eq!(one.before.is_some(), before.is_some(), "{one:?}");
                assert_eq!(one.after.is_some(), after.is_some(), "{one:?}");
            }
            let mut named: Vec<String> = values.into_iter().map(|one| one.setting).collect();
            let mut listed = file_change(path, before, after).unwrap().settings.unwrap();
            named.sort();
            listed.sort();
            assert_eq!(named, listed);
        }
        for legacy in [
            &b"hunter2 = \"hunter2\"\n"[..],
            b"[oidc]\nhunter2 = 1\n",
            b"outside_login_days = 4000\n",
            b"\xff",
        ] {
            for (before, after) in [(legacy, new.as_bytes()), (new.as_bytes(), legacy)] {
                assert_eq!(setting_values(path, Some(before), Some(after)), None);
                let change = file_change(path, Some(before), Some(after)).unwrap();
                assert_eq!(change.settings, None);
            }
        }
    }
}
