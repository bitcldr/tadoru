//! The input of the fuzz target `settings_body`, and what it holds `api::routes::settings_payload`
//! to. The target and `tests/regressions.rs` share this file, so a replay under `cargo test`
//! checks what the fuzzer checks.
//!
//! An input is one byte, then the body as UTF-8. With [`OWN_LISTS`] clear, the two low bits of the
//! byte choose `server.toml`, `node.toml` or the zone of [`FILES`]. With it set, the lowest bit
//! chooses `blocking.toml` or `clients.toml`. The next two bits choose a content type of
//! [`TYPES`]. So an input written before the two files arrived reads as it did. The seeds come from
//! `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p api seeds`.
//!
//! What a payload must hold:
//!
//! - The body reads as a JSON object of at least one member, and was sent as JSON.
//! - Each member is one `Set` or one `Unset`, in the order that `serde_json` gives the members
//!   (sorted by name, as the crate is built without `preserve_order`), of the file chosen, at
//!   the name of the member as it was sent: one change for one member, a `Batch` for more. A
//!   `null` is an `Unset`, and any other value a `Set`.
//! - The value of each `Set` reads as TOML and is the value sent. A list of objects is one `Set`
//!   of a list of tables of the file, with one table per object, holding its keys that are not
//!   `null`.
//!
//! What a problem must hold:
//!
//! - It is 415 for a body not sent as JSON. A JSON data error is 422. A syntax error or a
//!   payload that cannot name settings is 400.
//! - Its detail is at most [`DETAIL_SLACK`] bytes longer than the body. The detail names at most
//!   the setting and one key of an entry, which are parts of the body, around a fixed sentence.
//! - A body sent as JSON that is a non-empty object of `null`, a string, a boolean, a number that
//!   TOML holds, or a list of those with no `null` and no object, is not refused, unless a member
//!   names the table that holds a list of tables, in any spelling of its key path: `transfer` and
//!   `update` of `zone.toml`, and `zones.transfer` of `server.toml` ([`HELD_TABLES`]). Such a
//!   member is refused whatever its value, and no payload holds one. The list itself, such as
//!   `transfer.allow`, is taken.
//! - A body that names one member twice in one object, at any depth, is refused, and so is a body
//!   whose two names read as one key path, such as `update.allow` and `'update'.allow`
//!   ([`repeats`]). No payload holds either.
//! - A list of objects is taken at a name that reads, as a key path, as a list of tables of the
//!   file, in any spelling, such as `'transfer'.allow`.
//! - `member` and `group` of `zone.toml`, in any spelling ([`WHOLE_TABLES`]), take any value: an
//!   object, a list, objects inside either at any depth. The `Set` holds the value sent, each
//!   object as an inline table less its `null` keys, and the writer of the file judges its shape.
//!   The object of `member`, and each object of the list of `group`, gain `taken_out`: the list of
//!   its keys of [`PROTECTED`] sent as `null`, where it names one. A body that sends `taken_out` in
//!   one of those objects is refused.
//! - A member whose value, read through its key path at any depth, holds a setting of transfers
//!   over TLS of a wrong shape is refused 422 before the check of a member twice ([`wrong_xot`]):
//!   `primary_pins` and `client_certificate` that are not a list of strings,
//!   `primary_client_certificate` that is not a boolean, `transfer` that is not an object, and
//!   `allow` inside `transfer` that is not a list of objects. `null` passes at each of them.
//! - A body whose text holds `client_certificate`, `primary_pins` or `transfer` gets fixed words in
//!   each refusal ([`XOT_WORDS`]), and its `setting`, where there is one, holds the keys of the
//!   settings of transfers alone.

use axum::http::{HeaderMap, HeaderValue, header};
use config::Payload;
use serde_json::Value;

/// The files of the `PATCH` routes. The first three go by the two low bits of the first byte,
/// where slot 3 reads as the zone too. The last two go by the lowest bit, with [`OWN_LISTS`] set.
pub const FILES: [&str; 5] = [
    "server.toml",
    "node.toml",
    "zones/home/zone.toml",
    "blocking.toml",
    "clients.toml",
];

/// The bit of the first byte that chooses `blocking.toml` or `clients.toml`. No seed and no
/// regression set it before it arrived.
pub const OWN_LISTS: u8 = 0b1_0000;

/// The content types, by the next two bits, and whether each says JSON.
pub const TYPES: [(Option<&str>, bool); 4] = [
    (Some("application/json"), true),
    (Some("application/merge-patch+json"), true),
    (None, false),
    (Some("text/plain"), false),
];

/// How much longer than the body the detail of a problem may be.
pub const DETAIL_SLACK: usize = 512;

/// A decoded input.
#[derive(Debug)]
pub struct Input {
    pub file: &'static str,
    pub headers: HeaderMap,
    pub json: bool,
    pub body: String,
}

/// The input that `data` holds, or `None` where it is empty or the body is not text.
pub fn decode(data: &[u8]) -> Option<Input> {
    let (choice, rest) = data.split_first()?;
    let file = if choice & OWN_LISTS == 0 {
        FILES[usize::from(choice & 0b11).min(2)]
    } else {
        FILES[3 + usize::from(choice & 1)]
    };
    let (kind, json) = TYPES[usize::from((choice >> 2) & 0b11)];
    let mut headers = HeaderMap::new();
    if let Some(kind) = kind {
        headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(kind));
    }
    let body = std::str::from_utf8(rest).ok()?.to_string();
    Some(Input {
        file,
        headers,
        json,
        body,
    })
}

/// Whether the TOML value `toml` is the JSON value `json`. An inline table is an object less its
/// `null` keys.
fn same(json: &Value, toml: &toml_edit::Value) -> bool {
    match (json, toml) {
        (Value::Bool(sent), toml_edit::Value::Boolean(read)) => sent == read.value(),
        (Value::String(sent), toml_edit::Value::String(read)) => sent == read.value(),
        (Value::Number(sent), toml_edit::Value::Integer(read)) => {
            sent.as_i64() == Some(*read.value())
        }
        (Value::Number(sent), toml_edit::Value::Float(read)) => {
            sent.is_f64() && sent.as_f64() == Some(*read.value())
        }
        (Value::Array(sent), toml_edit::Value::Array(read)) => {
            sent.len() == read.len() && sent.iter().zip(read.iter()).all(|(a, b)| same(a, b))
        }
        (Value::Object(sent), toml_edit::Value::InlineTable(read)) => {
            let kept: Vec<(&String, &Value)> =
                sent.iter().filter(|(_, value)| !value.is_null()).collect();
            kept.len() == read.len()
                && kept
                    .iter()
                    .all(|(key, value)| read.get(key).is_some_and(|read| same(value, read)))
        }
        _ => false,
    }
}

/// The tables of `zone.toml` that a `Set` replaces whole, by their key paths, written here by hand.
pub const WHOLE_TABLES: [&str; 2] = ["member", "group"];

/// The settings of a table that a `null` names as taken out, and the member that names them,
/// written here by hand.
pub const PROTECTED: [&str; 3] = ["primary_key", "notify_key", "transfer"];
const TAKEN_OUT: &str = "taken_out";

/// The objects of a value of a whole table that gain [`TAKEN_OUT`]: the value itself, or each item
/// of the list.
fn marked_objects(value: &Value) -> Vec<&serde_json::Map<String, Value>> {
    match value {
        Value::Array(items) => items.iter().filter_map(Value::as_object).collect(),
        other => other.as_object().into_iter().collect(),
    }
}

/// `value`, a whole table as sent, with the [`TAKEN_OUT`] that the route writes into each of its
/// objects of [`marked_objects`].
fn with_marks(value: &Value) -> Value {
    let mark = |object: &serde_json::Map<String, Value>| {
        let mut object = object.clone();
        let names: Vec<Value> = PROTECTED
            .iter()
            .filter(|key| object.get(**key).is_some_and(Value::is_null))
            .map(|key| Value::String((*key).to_owned()))
            .collect();
        if !names.is_empty() {
            object.insert(String::from(TAKEN_OUT), Value::Array(names));
        }
        Value::Object(object)
    };
    match value {
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| match item.as_object() {
                    Some(object) => mark(object),
                    None => item.clone(),
                })
                .collect(),
        ),
        Value::Object(object) => mark(object),
        other => other.clone(),
    }
}

/// Whether `name`, read as a TOML key path, is a table of `file` that a `Set` replaces whole.
fn whole_table(file: &str, name: &str) -> bool {
    let Some(keys) = key_path(name) else {
        return false;
    };
    std::path::Path::new(file)
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        == Some("zone.toml")
        && keys.len() == 1
        && WHOLE_TABLES.contains(&keys[0].as_str())
}

/// Whether the model says the body can carry `value` at a table that a `Set` replaces whole: any
/// value, with objects at any depth, and no `null` in a list and no number past what TOML holds.
fn carriable_whole(value: &Value) -> bool {
    match value {
        Value::Null | Value::Bool(_) | Value::String(_) => true,
        Value::Number(number) => number.as_i64().is_some() || number.is_f64(),
        Value::Array(items) => items
            .iter()
            .all(|item| !item.is_null() && carriable_whole(item)),
        Value::Object(members) => members.values().all(carriable_whole),
    }
}

/// Whether the model says the body can carry `value`, a member that is no list of objects.
fn carriable(value: &Value, top: bool) -> bool {
    match value {
        Value::Null => top,
        Value::Bool(_) | Value::String(_) => true,
        Value::Number(number) => number.as_i64().is_some() || number.is_f64(),
        Value::Array(items) => items.iter().all(|item| carriable(item, false)),
        Value::Object(_) => false,
    }
}

/// The words of a body whose refusals have fixed words, written here by hand.
pub const XOT_WORDS: [&str; 3] = ["client_certificate", "primary_pins", "transfer"];

/// The keys that the `setting` of such a refusal can hold, with or without an index.
const XOT_PLACES: [&str; 8] = [
    "zones",
    "member",
    "group",
    "transfer",
    "allow",
    "primary_pins",
    "primary_client_certificate",
    "client_certificate",
];

/// Whether the member `name`, read as a key path, holds a setting of transfers over TLS of a wrong
/// shape at any depth: a list of pins that is not a list of strings, a flag that is not a boolean,
/// a `transfer` that is not an object, or its `allow` that is not a list of objects.
pub fn wrong_xot(name: &str, value: &Value) -> bool {
    fn wrong(parent: Option<&str>, key: Option<&str>, value: &Value) -> bool {
        let shape = match (parent, key) {
            _ if value.is_null() => true,
            (_, Some("primary_pins" | "client_certificate")) => value
                .as_array()
                .is_some_and(|items| items.iter().all(Value::is_string)),
            (_, Some("primary_client_certificate")) => value.is_boolean(),
            (_, Some("transfer")) => value.is_object(),
            (Some("transfer"), Some("allow")) => value
                .as_array()
                .is_some_and(|items| items.iter().all(Value::is_object)),
            _ => true,
        };
        !shape
            || match value {
                Value::Object(members) => members
                    .iter()
                    .any(|(inner, value)| wrong(key, Some(inner), value)),
                Value::Array(items) => items.iter().any(|item| wrong(key, None, item)),
                _ => false,
            }
    }
    // A key path writes nested tables, so each of its keys is judged as a key inside the value.
    key_path(name).is_some_and(|keys| {
        let nested = keys.iter().rev().fold(value.clone(), |inner, key| {
            Value::Object(serde_json::Map::from_iter([(key.clone(), inner)]))
        });
        wrong(None, None, &nested)
    })
}

/// The tables that hold a list of tables, by the file name and the key path of the table, written
/// here by hand rather than read from `config`, so the model does not copy the code it checks.
pub const HELD_TABLES: [(&str, &[&str]); 3] = [
    ("server.toml", &["zones", "transfer"]),
    ("zone.toml", &["transfer"]),
    ("zone.toml", &["update"]),
];

/// The key path of `name`, each key as it reads, or `None` where it does not read.
fn key_path(name: &str) -> Option<Vec<String>> {
    let keys = toml_edit::Key::parse(name).ok()?;
    Some(keys.iter().map(|key| key.get().to_owned()).collect())
}

/// Whether `name`, read as a TOML key path, is the table of `file` that holds a list of tables.
pub fn held_table(file: &str, name: &str) -> bool {
    let Some(keys) = key_path(name) else {
        return false;
    };
    let file_name = std::path::Path::new(file)
        .file_name()
        .and_then(std::ffi::OsStr::to_str);
    HELD_TABLES
        .iter()
        .any(|(held, table)| file_name == Some(*held) && keys.iter().eq(table.iter()))
}

/// Whether the JSON `body` names one member twice in one object, at any depth, or two names of its
/// top object read as one TOML key path. A body that does not read as JSON repeats no key path.
/// The members are found by a walk of the text, token by token, rather than as the route finds
/// them.
pub fn repeats(body: &str) -> bool {
    /// Whether the JSON text `text` repeats a member in any object, by a walk of its tokens.
    fn repeated_in(text: &str) -> bool {
        // A stack of the names of each open object, and whether the next string is a name.
        let mut objects: Vec<std::collections::HashSet<String>> = Vec::new();
        let mut kinds: Vec<char> = Vec::new();
        let mut expect_name = false;
        let mut chars = text.char_indices();
        while let Some((at, c)) = chars.next() {
            match c {
                '{' => {
                    objects.push(std::collections::HashSet::new());
                    kinds.push('{');
                    expect_name = true;
                }
                '[' => {
                    kinds.push('[');
                    expect_name = false;
                }
                '}' => {
                    objects.pop();
                    kinds.pop();
                    expect_name = false;
                }
                ']' => {
                    kinds.pop();
                    expect_name = false;
                }
                ',' => expect_name = kinds.last() == Some(&'{'),
                '"' => {
                    let mut read =
                        serde_json::Deserializer::from_str(&text[at..]).into_iter::<String>();
                    let Some(Ok(string)) = read.next() else {
                        return false;
                    };
                    let length = read.byte_offset();
                    for _ in 1..text[at..at + length].chars().count() {
                        chars.next();
                    }
                    if expect_name {
                        if let Some(names) = objects.last_mut()
                            && !names.insert(string)
                        {
                            return true;
                        }
                        expect_name = false;
                    }
                }
                _ => {}
            }
        }
        false
    }
    if repeated_in(body) {
        return true;
    }
    let Ok(Value::Object(object)) = serde_json::from_str::<Value>(body) else {
        return false;
    };
    let paths: Vec<Vec<String>> = object.keys().filter_map(|name| key_path(name)).collect();
    let mut unique = paths.clone();
    unique.sort();
    unique.dedup();
    unique.len() != paths.len()
}

/// Whether `name`, read as a TOML key path, is a list of tables of `file`.
fn takes_tables(file: &str, name: &str) -> bool {
    let Some(keys) = key_path(name) else {
        return false;
    };
    settings::rules::arrays_of(std::path::Path::new(file))
        .iter()
        .any(|array| keys.iter().map(String::as_str).eq(array.setting.split('.')))
}

/// Run `settings_payload` on `input`, panic where its answer breaks a rule above, and give it.
// The answer of `settings_payload` as it is, for the reason that `api` allows the lint.
#[allow(clippy::result_large_err)]
pub fn check(input: &Input) -> Result<Payload, api::Problem> {
    let answer = api::routes::settings_payload(&input.headers, input.file, &input.body);
    let parsed = serde_json::from_str::<Value>(&input.body);
    let object = parsed.as_ref().ok().and_then(Value::as_object);
    let shaped = object.is_some_and(|object| {
        !object.is_empty()
            && object
                .iter()
                .any(|(name, value)| !held_table(input.file, name) && wrong_xot(name, value))
    });
    let payload = match answer {
        Ok(payload) => payload,
        Err(problem) => {
            // A raw-value tag can fail while a value is deserialized, before a later syntax
            // error is read. Keep the data refusal apart from syntax and payload refusals.
            let wanted = if !input.json {
                415
            } else if parsed.as_ref().is_err_and(serde_json::Error::is_data) || shaped {
                422
            } else {
                400
            };
            if XOT_WORDS.iter().any(|word| input.body.contains(word)) {
                assert!(problem.detail.contains("repeats no part of"), "{problem:?}");
                let kept = problem.setting.as_deref().is_none_or(|setting| {
                    setting
                        .split('.')
                        .all(|part| XOT_PLACES.contains(&part.split('[').next().unwrap_or(part)))
                });
                assert!(kept, "{problem:?}");
            }
            assert_eq!(problem.status, wanted, "{problem:?}");
            assert!(
                problem.detail.len() <= input.body.len() + DETAIL_SLACK,
                "a detail of {} bytes for a body of {}",
                problem.detail.len(),
                input.body.len()
            );
            let model = object.filter(|object| {
                !object.is_empty()
                    && object.iter().all(|(name, value)| {
                        carriable(value, true)
                            || (whole_table(input.file, name)
                                && carriable_whole(value)
                                && !marked_objects(value)
                                    .iter()
                                    .any(|object| object.contains_key(TAKEN_OUT)))
                    })
                    && !object.keys().any(|name| held_table(input.file, name))
                    && !repeats(&input.body)
                    && !shaped
            });
            assert!(
                !input.json || model.is_none(),
                "a body the model carries was refused: {problem:?}"
            );
            return Err(problem);
        }
    };
    assert!(input.json, "a body not sent as JSON gave {payload:?}");
    assert!(
        !shaped,
        "a wrong shape of transfers over TLS gave {payload:?}"
    );
    assert!(
        !repeats(&input.body),
        "a body that repeats a member gave {payload:?}"
    );
    let object = object.expect("a payload from a body that is no JSON object");
    let members = match &payload {
        Payload::Batch(members) => {
            assert!(members.len() > 1, "a batch of {}", members.len());
            members.as_slice()
        }
        one => std::slice::from_ref(one),
    };
    assert_eq!(members.len(), object.len(), "one change per member");
    for (member, (name, sent)) in members.iter().zip(object) {
        assert!(
            !held_table(input.file, name),
            "{name} is the table that holds a list of tables, and it was taken"
        );
        let (path, setting) = match member {
            Payload::Set { path, setting, .. } | Payload::Unset { path, setting } => {
                (path, setting)
            }
            other => panic!("{name} gave {other:?}"),
        };
        assert_eq!(path.to_str(), Some(input.file), "{name}");
        assert_eq!(setting, name, "the setting is the name sent");
        let value = match member {
            Payload::Set { value, .. } => value,
            _ => {
                assert!(sent.is_null(), "{name} is unset and was sent as {sent}");
                continue;
            }
        };
        assert!(!sent.is_null(), "{name} was sent as null and is set");
        // A table is a group of settings, which a body names one at a time, but for a table
        // that a `Set` replaces whole.
        assert!(
            !sent.is_object() || whole_table(input.file, name),
            "{name} was sent as an object and is set"
        );
        let document: toml_edit::DocumentMut = format!("value = {value}")
            .parse()
            .unwrap_or_else(|error| panic!("{name} = {value} does not read as TOML: {error}"));
        // One value and nothing after it, as `set_in_text` refuses more.
        assert_eq!(
            document.len(),
            1,
            "{name} = {value} holds more than a value"
        );
        let read = document
            .get("value")
            .and_then(toml_edit::Item::as_value)
            .unwrap_or_else(|| panic!("{name} = {value} holds no value"));
        let expected = match whole_table(input.file, name) {
            true => {
                assert!(
                    !marked_objects(sent)
                        .iter()
                        .any(|object| object.contains_key(TAKEN_OUT)),
                    "{name} sent {TAKEN_OUT} and was taken"
                );
                with_marks(sent)
            }
            false => sent.clone(),
        };
        assert!(
            same(&expected, read),
            "{name} was sent as {sent} and set to {value}"
        );
        if sent
            .as_array()
            .is_some_and(|items| items.iter().any(Value::is_object))
        {
            assert!(
                takes_tables(input.file, name) || whole_table(input.file, name),
                "{name} takes no tables in {}",
                input.file
            );
        }
    }
    Ok(payload)
}
