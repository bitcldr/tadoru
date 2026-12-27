//! The fixed words of a decode error of a setting: the kind of the fault, and what the setting
//! takes, never the value.
//!
//! The words of serde for a value of the wrong type repeat the value, as in `invalid type: string
//! "...", expected u32`. A refusal goes to the caller, the ledger of the revisions and the health
//! report, which a viewer reads, and the value can be a key pasted into the wrong field. So the
//! words of a decode error are built here from the kind of the fault and from the words of the
//! type, which the code wrote. The place of the refusal names the setting.

use std::path::Path;

use crate::xot_input::NO_PART;

/// The words of a decode error whose kind is not one that [`words`] reads.
pub const OTHER_WORDS: &str =
    "is not a value that it takes. This error repeats no part of the value";

/// The fixed words of `message`, the words of serde for a decode error of a setting, as TOML or
/// JSON gave it: the kind of the fault, with what the setting takes where the words of the type
/// say it.
///
/// Each kind that serde words itself ends with the words of the type, which follow the last
/// `, expected ` of the message, so no part of the value can follow it: a value is written before
/// it, in quotes or in backticks. A key that the type does not know, a key that it needs and a key
/// named twice keep the words of serde, which name the key and no value. Every other message,
/// such as the words of a reader of the code that can repeat the value, gives [`OTHER_WORDS`].
pub fn words(message: &str) -> String {
    if names_a_key(message) {
        return message.to_owned();
    }
    let expected = || {
        message
            .rsplit_once(", expected ")
            .map(|(_, expected)| expected)
    };
    let said = if let Some(found) = message.strip_prefix("invalid type: ") {
        expected().map(|expected| {
            format!(
                "is {} where it takes {}",
                found_words(found),
                takes(expected)
            )
        })
    } else if message.starts_with("invalid value: ") {
        expected().map(|expected| format!("is outside what it takes: {}", takes(expected)))
    } else if message.starts_with("invalid length ") {
        expected().map(|expected| {
            format!(
                "holds the wrong number of entries: it takes {}",
                takes(expected)
            )
        })
    } else if message.starts_with("unknown variant `") {
        match message.ends_with("`, there are no variants") {
            true => Some(String::from("names a value that it does not take")),
            false => expected().map(|expected| {
                format!("names a value that it does not take: it takes {expected}")
            }),
        }
    } else {
        None
    };
    match said {
        Some(said) => format!("{said}. {NO_PART}"),
        None => String::from(OTHER_WORDS),
    }
}

/// Whether `message`, the words of serde for a decode error, is about a key and not about a value:
/// a key that the type does not know, a key that it needs, or a key named twice.
pub fn names_a_key(message: &str) -> bool {
    ["unknown field `", "missing field `", "duplicate field `"]
        .iter()
        .any(|kept| message.starts_with(kept))
}

/// The kind of a value that serde found, from the first word of how it shows the value: the word
/// alone, never the value after it.
fn found_words(found: &str) -> &'static str {
    match found.split([' ', ',']).next().unwrap_or_default() {
        "string" => "a string",
        "integer" => "a whole number",
        "floating" => "a number with a fraction",
        "boolean" => "true or false",
        "sequence" => "a list",
        // A TOML date reaches the reader as a table of one private key.
        "map" => "a table or a date",
        "character" => "a character",
        _ => "a value of another type",
    }
}

/// What a setting takes, in plain words, from the words of its type, which the code wrote.
fn takes(expected: &str) -> String {
    let plain = match expected {
        "u8" => "a whole number from 0 to 255",
        "u16" => "a whole number from 0 to 65535",
        "u32" => "a whole number from 0 to 4294967295",
        "u64" | "usize" => "a whole number of 0 or more",
        "i8" | "i16" | "i32" | "i64" | "isize" => "a whole number",
        "f32" | "f64" => "a number",
        "a boolean" => "true or false",
        "a sequence" => "a list",
        "a map" => "a table",
        other if other.starts_with("struct ") => "a table",
        other => return other.to_owned(),
    };
    plain.to_owned()
}

/// Whether `value`, the TOML text of a change of `setting` in the file at `path`, decodes as the
/// value of that setting, read with the setting alone in the file. A file whose settings this
/// build does not read counts as decoded, since nothing here can tell. A value of a setting that
/// does not read as a key path, or that the file does not know, decodes as nothing, and so does a
/// value that the reader refuses for any reason. The summary of a change leaves out a value that
/// does not decode, so the row of its refusal holds no part of it, as the refusal holds none.
pub fn decodes(path: &Path, setting: &str, value: &str) -> bool {
    let read: fn(&str) -> Option<toml::de::Error> = match path
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
    {
        Some(crate::node::FILE) => |text| toml::from_str::<crate::raw::Node>(text).err(),
        Some(crate::server::FILE) => |text| toml::from_str::<crate::raw::Server>(text).err(),
        Some(crate::blocking::FILE) => |text| toml::from_str::<crate::raw::Blocking>(text).err(),
        Some(crate::clients::FILE) => |text| toml::from_str::<crate::raw::Clients>(text).err(),
        Some(crate::sign_in::FILE) => |text| toml::from_str::<crate::raw::SignIn>(text).err(),
        Some(crate::zones::META) => |text| toml::from_str::<crate::raw::Zone>(text).err(),
        _ => return true,
    };
    let Ok(keys) = toml_edit::Key::parse(setting) else {
        return false;
    };
    let Ok(document) = crate::toml_text::editable(&format!("value = {value}")) else {
        return false;
    };
    let Some(mut item) = document.as_table().get("value").cloned() else {
        return false;
    };
    // The member that names the settings that a table of a catalog takes out is the server's own,
    // and no file holds it.
    if crate::replaced_whole(path, setting)
        && let Some(value) = item.as_value_mut()
    {
        let tables: Vec<&mut toml_edit::InlineTable> = match value {
            toml_edit::Value::InlineTable(table) => vec![table],
            toml_edit::Value::Array(items) => items
                .iter_mut()
                .filter_map(toml_edit::Value::as_inline_table_mut)
                .collect(),
            _ => Vec::new(),
        };
        for table in tables {
            table.remove(crate::TAKEN_OUT);
        }
    }
    for key in keys.iter().skip(1).rev() {
        let mut table = toml_edit::Table::new();
        table.set_implicit(true);
        table.insert(key.get(), item);
        item = toml_edit::Item::Table(table);
    }
    let mut probe = toml_edit::Table::new();
    if let Some(first) = keys.first() {
        probe.insert(first.get(), item);
    }
    read(&toml_edit::DocumentMut::from(probe).to_string()).is_none()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "decode_words/tests.rs"]
mod tests;
