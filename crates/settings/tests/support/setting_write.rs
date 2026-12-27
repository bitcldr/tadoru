//! The input of the fuzz target `setting_write`, and what it holds `settings::edit::edit_text`
//! to. The target and `tests/regressions.rs` share this file, so a replay under `cargo test`
//! checks what the fuzzer checks.
//!
//! An input is one byte that chooses a file of [`FILES`] or [`LAST`], then UTF-8: the text of the file, a NUL,
//! the setting, and where a second NUL follows, the value as TOML text. With no value the change
//! is an `Unset`. The seeds come from `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p settings seeds`.
//!
//! What a text that `edit_text` gives must hold:
//!
//! - It reads as TOML.
//! - A `Set` of a setting of one value reads back as the value sent, and an `Unset` leaves no
//!   such key. Every other value of the file is as it was.
//! - A `Set` of an array of tables that changes the text writes one entry per table sent, with
//!   each key written as sent, and a key sent and left out at the default of its rule. An
//!   `Unset` leaves no entry. Every other value of the file is as it was. For an array inside a
//!   table whose table means something with no entry, `[[transfer.allow]]` of `zone.toml`, an
//!   empty list leaves the table and an `Unset` takes it out.
//! - A write of `member` or `group` of `zone.toml` (`settings::replaced_whole`) changes no other
//!   value, the table of the other name included. Where the text changed, the table reads as the
//!   value sent, each `transfer` with no rule as an empty table.
//! - A `node.toml` that it gives is read by `settings::Node::validate`, which never panics. Where it
//!   reads, the six DNS listen lists that the writer gives read back as the same entries, with
//!   their devices. On a system that is not Linux, no entry names a device, which the read
//!   refuses there (`read_node`).

use std::path::PathBuf;

use settings::ConfigError;
use settings::edit::Edit;

/// The files that take settings, by the first byte of an input modulo [`SLOTS`].
pub const FILES: [&str; 5] = [
    "server.toml",
    "node.toml",
    "blocking.toml",
    "zones/home/zone.toml",
    "clients.toml",
];

/// The file of the last slot. A slot between it and those of [`FILES`] is `clients.toml`, so an input of
/// before keeps its file.
pub const LAST: &str = "sign-in.toml";

/// The slots of the first byte.
pub const SLOTS: usize = 8;

/// A decoded input: the text of the file and the change.
#[derive(Debug)]
pub struct Input {
    pub text: String,
    pub payload: Change,
}

/// The change of an input, which owns what the [`Edit`] of the write path borrows.
#[derive(Debug)]
pub enum Change {
    Set {
        path: PathBuf,
        setting: String,
        value: String,
    },
    Unset {
        path: PathBuf,
        setting: String,
    },
}

impl Change {
    /// The edit of the write path that this change is.
    pub fn edit(&self) -> Edit<'_> {
        match self {
            Self::Set {
                path,
                setting,
                value,
            } => Edit::Set {
                path,
                setting,
                value,
            },
            Self::Unset { path, setting } => Edit::Unset { path, setting },
        }
    }
}

/// The input that `data` holds, or `None` where it holds no setting or is not text.
pub fn decode(data: &[u8]) -> Option<Input> {
    let (choice, rest) = data.split_first()?;
    let slot = usize::from(*choice) % SLOTS;
    let path = PathBuf::from(match FILES.get(slot) {
        Some(file) => file,
        None if slot == SLOTS - 1 => LAST,
        None => FILES[FILES.len() - 1],
    });
    let mut parts = std::str::from_utf8(rest).ok()?.splitn(3, '\0');
    let text = parts.next()?.to_string();
    let setting = parts.next()?.to_string();
    let payload = match parts.next() {
        Some(value) => Change::Set {
            path,
            setting,
            value: value.to_string(),
        },
        None => Change::Unset { path, setting },
    };
    Some(Input { text, payload })
}

/// A value as text with the keys of each table in order, so two values compare whatever the
/// order of their keys, and a NaN equals a NaN.
fn canon(value: &toml::Value) -> String {
    match value {
        toml::Value::Table(table) => {
            let mut keys: Vec<(&String, &toml::Value)> = table.iter().collect();
            keys.sort_by(|left, right| left.0.cmp(right.0));
            let keys: Vec<String> = keys
                .into_iter()
                .map(|(key, value)| format!("{key:?}={}", canon(value)))
                .collect();
            format!("{{{}}}", keys.join(","))
        }
        toml::Value::Array(items) => {
            let items: Vec<String> = items.iter().map(canon).collect();
            format!("[{}]", items.join(","))
        }
        toml::Value::Float(float) if float.is_nan() => "nan".to_string(),
        // `-0.0 + 0.0` is `0.0`, so the two zeros print alike, as the writer reads them equal.
        toml::Value::Float(float) => format!("{:?}", float + 0.0),
        other => format!("{other:?}"),
    }
}

fn read(text: &str, what: &str) -> toml::Table {
    toml::from_str(text).unwrap_or_else(|error| panic!("{what} does not read as TOML: {error}"))
}

/// The value that a table of `member` or `group` reads as once written: a `transfer` with no rule
/// as the empty table that its header gives, and `take = true` of a profile, the default, left out
/// where `profile`. `[member]` takes no `take`, so the writer leaves none of it out.
fn as_written(value: &toml::Value, profile: bool) -> toml::Value {
    match value {
        toml::Value::Array(items) => {
            toml::Value::Array(items.iter().map(|item| as_written(item, profile)).collect())
        }
        toml::Value::Table(table) => {
            let mut table = table.clone();
            if profile && table.get("take") == Some(&toml::Value::Boolean(true)) {
                table.remove("take");
            }
            if let Some(toml::Value::Table(transfer)) = table.get_mut("transfer")
                && transfer
                    .get("allow")
                    .and_then(toml::Value::as_array)
                    .is_some_and(Vec::is_empty)
            {
                transfer.remove("allow");
            }
            toml::Value::Table(table)
        }
        other => other.clone(),
    }
}

/// The rules of a write of `member` or `group` of `zone.toml`, a table replaced whole with the
/// rules under it: every other value of the file is as it was, the table of the other name
/// included. Where the text changed, the table reads as the value sent, a `transfer` with no rule
/// as an empty table, and an `Unset` or an empty list of profiles leaves none.
fn whole(
    input: &Input,
    after: &str,
    (mut before, mut written): (toml::Table, toml::Table),
    keys: &[String],
    sent: Option<toml::Value>,
) -> Result<String, ConfigError> {
    let name = &keys[0];
    before.remove(name);
    let new = written.remove(name);
    assert_eq!(
        canon(&toml::Value::Table(written)),
        canon(&toml::Value::Table(before)),
        "a write of {name} changed another value\n{after}"
    );
    if after == input.text {
        return Ok(after.to_string());
    }
    let wanted = sent
        .filter(|sent| !sent.as_array().is_some_and(Vec::is_empty))
        .map(|sent| as_written(&sent, name.as_str() == "group"));
    assert_eq!(
        new.as_ref().map(canon),
        wanted.as_ref().map(canon),
        "{name} does not read as sent\n{after}"
    );
    Ok(after.to_string())
}

/// The table that holds the last key of `keys`, made where `make`, or `None`.
fn parent_of<'a>(
    mut table: &'a mut toml::Table,
    keys: &[String],
    make: bool,
) -> Option<&'a mut toml::Table> {
    for key in keys {
        if make && !table.contains_key(key) {
            table.insert(key.clone(), toml::Value::Table(toml::Table::new()));
        }
        table = table.get_mut(key)?.as_table_mut()?;
    }
    Some(table)
}

/// Take the value at `keys` out of `table`, and each table on the way that it leaves empty: a
/// table that holds nothing but an array of tables is the array's, whichever side writes it.
fn take(table: &mut toml::Table, keys: &[String]) -> Option<toml::Value> {
    let (first, rest) = keys.split_first()?;
    if rest.is_empty() {
        return table.remove(first);
    }
    let inner = table.get_mut(first)?.as_table_mut()?;
    let taken = take(inner, rest);
    if inner.is_empty() {
        table.remove(first);
    }
    taken
}

/// The read of `text` as a `node.toml`, or `None` where it is not one in its shape. Panics where
/// a node that reads breaks a rule of the six DNS listen lists: one that its writer gives reads
/// back as other entries, or an entry names a device on a system that is not Linux. Panics too
/// where the routes of the four settings of the proxy written back read as other routes.
pub fn read_node(text: &str) -> Option<Result<settings::Node, settings::ConfigError>> {
    let raw: settings::raw::Node = toml::from_str(text).ok()?;
    let file = std::path::Path::new("node.toml");
    let read = settings::Node::validate(raw, file);
    if let Ok(node) = &read {
        let again = settings::Node::validate(settings::raw::Node::from(node), file).unwrap_or_else(
            |error| panic!("the node written does not read again: {error}\n{text}"),
        );
        assert_eq!(
            node.routes(),
            again.routes(),
            "the routes written read back as others\n{text}"
        );
        for (setting, entries, read_again) in [
            ("listen", node.listen(), again.listen()),
            ("tls_listen", node.tls_listen(), again.tls_listen()),
            ("https_listen", node.https_listen(), again.https_listen()),
            ("http_listen", node.http_listen(), again.http_listen()),
            ("quic_listen", node.quic_listen(), again.quic_listen()),
            ("http3_listen", node.http3_listen(), again.http3_listen()),
        ] {
            assert_eq!(
                entries, read_again,
                "{setting} written reads back as others\n{text}"
            );
            assert!(
                cfg!(target_os = "linux") || entries.iter().all(|entry| entry.device().is_none()),
                "{setting} took a device off Linux\n{text}"
            );
        }
    }
    Some(read)
}

/// Run `edit_text` on `input`, panic where a text it gives breaks a rule above, and give what it
/// gave.
pub fn check(input: &Input) -> Result<String, ConfigError> {
    let (Change::Set { path, setting, .. } | Change::Unset { path, setting }) = &input.payload;
    let after = settings::edit::edit_text(path, &input.text, &input.payload.edit())?;
    if path == std::path::Path::new("node.toml") {
        read_node(&after);
    }
    let mut before = read(&input.text, "the text that edit_text took");
    let mut written = read(&after, "the text that edit_text gave");
    let keys: Vec<String> = toml_edit::Key::parse(setting)
        .unwrap_or_else(|error| panic!("edit_text took the setting {setting:?}: {error}"))
        .iter()
        .map(|key| key.get().to_string())
        .collect();
    let (last, parents) = keys.split_last().expect("a setting of no key");
    let array = settings::rules::arrays_of(path)
        .iter()
        .find(|array| array.setting.split('.').eq(keys.iter().map(String::as_str)));
    let sent = match &input.payload {
        Change::Set { value, .. } => Some(
            read(&format!("value = {value}"), "the value that edit_text took")
                .remove("value")
                .expect("a value"),
        ),
        _ => None,
    };
    if settings::replaced_whole(path, setting) {
        return whole(input, &after, (before, written), &keys, sent);
    }
    let Some(array) = array else {
        // One value: the text before with that one change.
        match sent {
            Some(sent) => {
                parent_of(&mut before, parents, true)
                    .unwrap_or_else(|| panic!("edit_text set {setting} under a value\n{after}"))
                    .insert(last.clone(), sent);
            }
            None => {
                if let Some(parent) = parent_of(&mut before, parents, false) {
                    parent.remove(last);
                }
            }
        }
        assert_eq!(
            canon(&toml::Value::Table(written)),
            canon(&toml::Value::Table(before)),
            "the text written is not the text before with {setting} changed alone\n{after}"
        );
        return Ok(after);
    };
    // An array whose table means something with no entry: a written empty list leaves that table,
    // and an `Unset` leaves none.
    if array.emptied == settings::rules::Emptied::KeepsTable {
        let holds = parent_of(&mut written.clone(), parents, false).is_some();
        match &sent {
            Some(sent) if sent.as_array().is_some_and(Vec::is_empty) => {
                assert!(holds, "an empty list of {setting} left no table\n{after}");
            }
            Some(_) => {}
            None => assert!(!holds, "an unset of {setting} left its table\n{after}"),
        }
    }
    take(&mut before, &keys);
    let new = take(&mut written, &keys);
    assert_eq!(
        canon(&toml::Value::Table(written)),
        canon(&toml::Value::Table(before)),
        "the blocks of {setting} changed another value\n{after}"
    );
    if after == input.text {
        return Ok(after);
    }
    let blocks = new.map_or_else(Vec::new, |new| {
        new.as_array().expect("blocks written as an array").clone()
    });
    let entries = sent.map_or_else(Vec::new, |sent| {
        sent.as_array().expect("a list sent for blocks").clone()
    });
    assert_eq!(blocks.len(), entries.len(), "one block per entry\n{after}");
    for (block, entry) in blocks.iter().zip(&entries) {
        let (Some(block), Some(entry)) = (block.as_table(), entry.as_table()) else {
            panic!("an entry or a block that is not a table\n{after}");
        };
        for (key, value) in block {
            let wanted = entry.get(key).map(canon);
            assert_eq!(Some(canon(value)), wanted, "{key} of a block\n{after}");
        }
        // A key sent and not written is one at the default of its rule.
        for (key, value) in entry.iter().filter(|(key, _)| !block.contains_key(*key)) {
            let default = array
                .keys
                .iter()
                .find(|rule| rule.setting == key)
                .and_then(|rule| rule.default)
                .map(|default| read(&format!("value = {default}"), "a default"))
                .and_then(|mut table| table.remove("value"));
            assert_eq!(
                default.as_ref().map(canon),
                Some(canon(value)),
                "{key} was sent and left out of a block, and is not at its default\n{after}"
            );
        }
    }
    Ok(after)
}
