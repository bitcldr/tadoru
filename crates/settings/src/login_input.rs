//! What a refusal and a summary say of a change of `sign-in.toml` or of `console_url`.
//!
//! Somebody can paste a secret into either, and the words go to the caller, to the log and to the history.
//! So no text here repeats a part of the change.

use std::path::Path;

use crate::error::ConfigError;
use crate::sign_in;

/// The setting of `node.toml` that says where a login comes back to.
pub const CONSOLE_URL: &str = "console_url";

/// The words of a value that is refused.
const VALUE: &str = "does not take this value. Send one value as TOML spells it, such as \"text\", 7, true \
                     or [\"a\", \"b\"]. This error repeats no part of the value";

/// The words of a file that no edit of one setting can change.
const FILE_TEXT: &str = "does not read as TOML, so no single setting of it can change. Send the whole \
                         file. This error repeats no part of the text";

/// Whether a change of `setting` to `value` in the file at `path` is one of `console_url`: by its key in each
/// spelling, by a key below it, and by a text that names it and does not read, or that brings it along. The
/// key counts in each file, because somebody can name the wrong one.
pub fn names_console_url(path: &Path, setting: &str, value: Option<&str>) -> bool {
    let key = match toml_edit::Key::parse(setting) {
        Ok(keys) => keys.first().is_some_and(|key| key.get() == CONSOLE_URL),
        Err(_) => can_spell(path, setting),
    };
    key || value.is_some_and(|value| {
        crate::toml_text::editable(&format!("value = {value}"))
            .map_or(true, |document| document.len() != 1)
            && can_spell(path, value)
    })
}

/// Whether `text` can hold the key: as it is, and in the file that has the key also with a letter of it as an
/// escape.
fn can_spell(path: &Path, text: &str) -> bool {
    let of_node = path
        .to_str()
        .is_some_and(|name| name.eq_ignore_ascii_case(crate::node::FILE));
    text.contains(CONSOLE_URL) || (of_node && text.contains('\\'))
}

fn fixed(error: ConfigError, setting: &str, problem: &str) -> ConfigError {
    ConfigError {
        setting: Some(setting.to_owned()),
        problem: problem.to_owned(),
        ..error
    }
}

/// The refusal `error` of the edit of `setting` in the file at `path`, with fixed words where the edit is
/// one of the two. `text` is the file before the edit.
pub(crate) fn withheld(
    error: ConfigError,
    path: &Path,
    text: &str,
    setting: &str,
    value: Option<&str>,
) -> ConfigError {
    let in_sign_in = sign_in::is_its_name(path);
    let in_file = error.setting.as_deref() == Some("content")
        && crate::toml_text::editable(text).is_err()
        && (in_sign_in || can_spell(path, text));
    if in_file {
        return fixed(error, "content", FILE_TEXT);
    }
    if in_sign_in {
        return match sign_in::known_setting(setting) {
            // A setting that is put back to its default brings no text of its own.
            Some(_) if value.is_none() => error,
            Some(known) => fixed(error, known, VALUE),
            None => fixed(
                error,
                "payload",
                "names a setting that this file does not have",
            ),
        };
    }
    match names_console_url(path, setting, value) {
        true => fixed(error, CONSOLE_URL, VALUE),
        false => error,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
