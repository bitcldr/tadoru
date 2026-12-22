//! The edit of one setting in the text of a file: a value written for it, or the setting put back
//! to its default, with every other byte of the text left alone.
//!
//! `toml_edit` keeps the comments and the whitespace of a document, so the text that comes back is
//! the operator's file with one setting changed. A setting whose rule is a list of tables is
//! written as `[[name]]` blocks (`blocks`). The command `edit_text` of the write path hands a
//! `Set` or an `Unset` here as an [`Edit`], and the fuzz target `setting_write` reaches it there.

use std::path::Path;

use crate::error::ConfigError;

mod blocks;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod depth_tests;
mod profiles;
pub use profiles::{PROTECTED, TAKEN_OUT};
pub use profiles::{taken_out_places, taken_out_summary};
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod update_tests;

/// Whether `setting` of the file at `path` is a table that a `Set` replaces whole with the rules
/// under it, `member` or `group` of `zone.toml`, so a body sends it as one object or a list of
/// them, with `transfer` as an object inside.
pub fn replaced_whole(path: &Path, setting: &str) -> bool {
    profiles::named(path, setting).is_some()
}

/// The most parts of the dotted name of a setting of any file: `update.aging.refresh_interval` of
/// `zone.toml`. `edit_text` refuses a deeper name before any edit, because a `Set` makes one table
/// per part, and `toml_edit` writes and drops a document by recursion per level. Its parser stops
/// a key at 81 parts today, and a name of 100 000 parts fits in a body of 8 MiB, so the bound is
/// ours rather than a limit of a dependency. A test holds it to the raw types.
const MOST_SETTING_PARTS: usize = 3;

/// The number of parts of the dotted name `setting`: one more than its dots outside quotes. It
/// counts before `toml_edit::Key::parse`, which refuses 81 parts or more with words that echo the
/// whole name. A name that does not read as a key is refused later, by the edit.
fn parts_of(setting: &str) -> usize {
    let mut parts = 1;
    let mut quote = None;
    let mut escaped = false;
    for c in setting.chars() {
        match quote {
            Some('"') if escaped => escaped = false,
            Some('"') if c == '\\' => escaped = true,
            Some(open) if c == open => quote = None,
            Some(_) => {}
            None if c == '"' || c == '\'' => quote = Some(c),
            None if c == '.' => parts += 1,
            None => {}
        }
    }
    parts
}

/// The refusal of a setting of `parts` parts, which names its start alone, so a long name is not
/// sent back whole.
fn too_deep(file: &Path, setting: &str, parts: usize) -> ConfigError {
    let mut end = setting.len().min(64);
    while !setting.is_char_boundary(end) {
        end -= 1;
    }
    let shown = if end < setting.len() {
        format!("{}...", &setting[..end])
    } else {
        setting.to_string()
    };
    ConfigError::invalid(
        file,
        &shown,
        format!(
            "has {parts} parts, and no setting of a file has more than {MOST_SETTING_PARTS}, so it \
             is not a setting this file can hold"
        ),
    )
}

/// One change of one setting of a file: a value written for it, or the setting put back to its
/// default. `path` is the path of the file inside the config root, which chooses the rules of the
/// file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Edit<'a> {
    /// `setting` takes the TOML text `value`.
    Set {
        path: &'a Path,
        setting: &'a str,
        value: &'a str,
    },
    /// `setting` goes back to its default.
    Unset { path: &'a Path, setting: &'a str },
}

/// The text of a file after `edit`, with the rest of the text left alone. The path of the edit
/// chooses the rules of the file, and `file` names the file in a refusal.
///
/// Where the setting or the value names a setting of transfers over TLS, each refusal of the edit
/// has fixed words at the place of that setting ([`crate::xot_input::withheld`]): a key inside
/// such a setting can be text of the value, and the words of the editor can repeat it. The editors
/// of a list of tables and of `member` and `group` name the place of their own setting, and give
/// fixed words of their own where they would repeat the value, so their refusals stay.
pub fn edit_text(file: &Path, text: &str, edit: &Edit<'_>) -> Result<String, ConfigError> {
    let (path, setting, value) = match *edit {
        Edit::Set {
            path,
            setting,
            value,
        } => (path, setting, Some(value)),
        Edit::Unset { path, setting } => (path, setting, None),
    };
    // Judged on a refusal alone, so an edit that passes reads its value once.
    let xot = || {
        profiles::named(path, setting).is_none()
            && blocks::array_of(path, setting).is_none()
            && (crate::xot_input::names_xot(setting)
                || value.is_some_and(crate::xot_input::in_value))
    };
    // A refusal of the text of the file as it is holds nothing of the edit, so it stays.
    let of_the_file = |error: &ConfigError| {
        error.setting.as_deref() == Some("content") && crate::toml_text::editable(text).is_err()
    };
    edited(file, text, edit).map_err(|error| match xot() && !of_the_file(&error) {
        true => crate::xot_input::withheld(error, setting),
        false => error,
    })
}

/// [`edit_text`], in the words of each check of the editor.
fn edited(file: &Path, text: &str, edit: &Edit<'_>) -> Result<String, ConfigError> {
    let (Edit::Set { path, setting, .. } | Edit::Unset { path, setting }) = *edit;
    let parts = parts_of(setting);
    if parts > MOST_SETTING_PARTS {
        return Err(too_deep(file, setting, parts));
    }
    // `member` and `group` of a secondary catalog zone go whole with their rules, before an array
    // of tables, a value, or the refusal of an `Unset` of a table.
    if let Some(which) = profiles::named(path, setting) {
        let value = match *edit {
            Edit::Set { value, .. } => Some(value),
            Edit::Unset { .. } => None,
        };
        return profiles::replace(file, text, which, value);
    }
    match *edit {
        Edit::Set {
            path,
            setting,
            value,
        } => match blocks::array_of(path, setting) {
            // A list of tables replaces every block of an array of tables.
            Some(array) => blocks::replace_blocks(file, text, array, Some(value)),
            // A notify list that checks to the one of the file keeps the text.
            None => set_in_text(file, text, setting, value)
                .map(|changed| crate::notify::kept(file, path, setting, text, changed)),
        },
        Edit::Unset { path, setting } => {
            // An array of tables goes whole: every block of it leaves the file.
            if let Some(array) = blocks::array_of(path, setting) {
                return blocks::replace_blocks(file, text, array, None);
            }
            // `[update.aging]` goes whole, so a zone that ages can be closed to updates.
            if names_aging(path, setting) {
                return aging_out(file, text, setting);
            }
            if names_a_table(path, setting) {
                return Err(ConfigError::invalid(
                    file,
                    setting,
                    "is a table of this file, and a table is not put back to its default whole. \
                     Send each key of it by its dotted name, or the whole file",
                ));
            }
            // The default text of a file that a first boot writes, where its settings are named.
            let documented = crate::defaults::ConfigFile::ALL
                .iter()
                .find(|known| known.names_its_settings() && Path::new(known.name()) == path)
                .map(|known| known.default_text());
            let changed = unset_in_text(file, text, setting, documented)?;
            if changed == text {
                check_known(file, path, setting)?;
            }
            Ok(changed)
        }
    }
}

/// One setting changed in a file's text, with everything else left alone.
///
/// `toml_edit` keeps a document tree with the comments and the whitespace in it,
/// so what comes back is the operator's file with one value different. A setting
/// that is not there yet is added at the end of the table, uncommented, which is
/// what "set it" means for a file whose defaults are all commented out.
pub fn set_in_text(
    file: &std::path::Path,
    text: &str,
    setting: &str,
    value: &str,
) -> Result<String, ConfigError> {
    // Each read goes through `toml_text`, whose strict read keeps a text that `toml_edit` cannot
    // recover from away from it.
    let mut document = crate::toml_text::editable(text)
        .map_err(|error| ConfigError::invalid(file, "content", error.to_string()))?;

    // The value is parsed as TOML rather than taken as a string, so `3` is a
    // number and `"3"` is text, exactly as the file spells them. A caller that
    // sends nonsense finds out here rather than at the next start.
    // A value of a setting of transfers over TLS is not repeated in a refusal.
    let xot = || crate::xot_input::at_setting(setting) || crate::xot_input::in_value(value);
    let parsed = crate::toml_text::editable(&format!("value = {value}")).map_err(|error| {
        ConfigError::invalid(
            file,
            setting,
            match xot() {
                true => String::from(crate::xot_input::WORDS),
                false => format!("{value} is not a value this file can hold: {error}"),
            },
        )
    })?;
    // One value, and nothing after it. `4\nmax_udp_payload = 512` parses as two settings
    // here, and reading the first quietly accepted a payload that asked for two changes
    // while the audit row named one. It also let the write below build a line with a second
    // setting after it. A caller that sends that finds out here. Found by review.
    if parsed.as_table().len() != 1 {
        return Err(ConfigError::invalid(
            file,
            setting,
            match xot() {
                true => String::from(crate::xot_input::WORDS),
                false => format!("{value:?} is more than one value, and a change carries one"),
            },
        ));
    }
    let item = parsed
        .get("value")
        .ok_or_else(|| ConfigError::invalid(file, setting, "has no value"))?
        .clone();

    // The setting is a TOML key path, parsed the way TOML parses one rather than
    // split on every dot. A name can hold a dot, and `user."first.last".role` is
    // three keys and not four. Splitting on the character wrote a table whose name
    // was the quotation marks. Found by a test that added a user.
    let path = toml_edit::Key::parse(setting).map_err(|error| {
        ConfigError::invalid(
            file,
            setting,
            format!("is not a setting this file can hold: {error}"),
        )
    })?;
    let path: Vec<String> = path.into_iter().map(|key| key.get().to_string()).collect();

    // A default file is prose and commented-out settings, so the first change to
    // one has nowhere to go: the document has no keys at all, and a new key lands
    // above the file's own banner while the commented default stays below saying
    // something else. Uncommenting the line the setting is documented at puts the
    // value where a person would have put it. Found by reading the file the API
    // had just edited.
    if path.len() == 1
        && document.get(setting).is_none()
        && let Some(uncommented) = uncomment_default(text, setting, value)
        && let Ok(parsed) = crate::toml_text::editable(&uncommented)
        && parsed.get(setting).is_some()
        && only_this_setting_arrived(&document, &parsed, setting)
    {
        return Ok(uncommented);
    }

    // A setting with no default of its own, such as `forwarder_timeout_ms`, has no commented line,
    // and only prose documents it. Its line goes under the one paragraph that names it, as the line
    // of such a key of a table does. The document edit below wrote it above the banner of a file of
    // comments, and it stays the way where no one paragraph names the setting.
    if path.len() == 1
        && document.get(setting).is_none()
        && let Some(placed) = under_prose(text, setting, value)
        && let Ok(parsed) = crate::toml_text::editable(&placed)
        && parsed.get(setting).is_some()
        && only_this_setting_arrived(&document, &parsed, setting)
    {
        return Ok(placed);
    }

    // A key of a table the file does not hold yet, such as `zones.default_ttl` in the file as it
    // ships: the commented `# [zones]` header and the one commented line of the key are brought to
    // life in place. A table added by the document edit below lands above the banner of a file of
    // comments, and every setting written after it then falls under the table. Review found it.
    // Where the file has no such header to bring to life, or the result holds more than the file
    // and this one key, the change is refused rather than written somewhere else.
    if let [parent, key] = path.as_slice()
        && document.get(parent).is_none()
    {
        if let Some(uncommented) = uncomment_table_default(text, parent, key, value, false)
            && let Ok(parsed) = crate::toml_text::editable(&uncommented)
            && only_this_table_key_arrived(&document, &parsed, parent, key)
        {
            return Ok(uncommented);
        }
        return Err(ConfigError::invalid(
            file,
            setting,
            format!(
                "names a key of [{parent}], and this file has no table {parent} and no commented \
                 `# [{parent}]` that {key} can be written under. Write the table in the file and \
                 send the whole file"
            ),
        ));
    }

    // A key that the file holds at the same value, in another spelling, such as `'36h'` for
    // `"36h"`, keeps the text, so a read sent back spends no revision.
    if let Some(held) = value_at(&document, &path)
        && let Some(sent) = item.as_value()
        && same_value(held, sent)
    {
        return Ok(text.to_string());
    }

    // A table with no header of its own, which holds only tables: the header of a list of tables
    // under it made it, as `[[zones.transfer.allow]]` makes `zones` in the file as it ships. Where
    // the file documents the table with a commented header and the commented line of the key, both
    // come to life in place, as for a table that the file does not hold. Where it does not, the
    // header and the key go right above the first block of the table. The edit of the document
    // below wrote the header of the table above the banner. Review found it.
    if let [parent, key] = path.as_slice()
        && document.get(parent).is_some_and(holds_only_tables)
    {
        let in_place = uncomment_table_default(text, parent, key, value, false);
        let beside = || header_above_blocks(text, parent, key, value);
        for written in [in_place, beside()].into_iter().flatten() {
            if let Ok(parsed) = crate::toml_text::editable(&written)
                && only_this_table_key_arrived(&document, &parsed, parent, key)
            {
                return Ok(written);
            }
        }
    }

    // A key that the live table does not hold yet, where the file documents it in a commented
    // line under the table: that line comes to life in place too. The edit of the document below
    // left the commented default standing, and wrote a bare line end into a file of CRLF. Review
    // found it.
    if let [parent, key] = path.as_slice()
        && let Some(live) = document.get(parent).and_then(toml_edit::Item::as_table)
        && live.get(key).is_none()
        && let Some(uncommented) = uncomment_table_default(text, parent, key, value, true)
        && let Ok(parsed) = crate::toml_text::editable(&uncommented)
        && one_key_joined(live, &document, &parsed, parent, key)
    {
        return Ok(uncommented);
    }

    // A key under a table that the file writes inline goes in place, as a key of its table.
    if under_inline(&document, &path) {
        return set_inside(file, text, setting, &path, value);
    }

    // A dotted setting reaches into a table. One level at a time, and a name that is not a table is
    // refused rather than replaced.
    let mut table = document.as_table_mut();
    let (last, parents) = path
        .split_last()
        .ok_or_else(|| ConfigError::invalid(file, setting, "is not a setting"))?;
    for parent in parents {
        table = table
            .entry(parent.as_str())
            .or_insert(toml_edit::Item::Table(toml_edit::Table::new()))
            .as_table_mut()
            .ok_or_else(|| {
                ConfigError::invalid(
                    file,
                    setting,
                    format!("{parent} is a value in this file, not a group of settings"),
                )
            })?;
        // An intermediate table with nothing of its own in it is not written out.
        // Setting `user."alice".role` otherwise produced an empty `[user]` header
        // above the entry, which is noise in a file people read. A table that does
        // hold values of its own still prints its header.
        table.set_implicit(true);
    }
    // The comment above a setting is the **key's** decoration, so replacing the
    // pair takes the comment with it. Kept and put back, which is the whole point
    // of editing the document rather than writing the file out again. Found by a
    // test that asserted the comments survived and watched them go.
    let last = last.as_str();
    let decor = table.key(last).map(|key| key.leaf_decor().clone());
    // And the comment **after** a value is the value's own decoration, so a
    // setting written `max_retries = 3 # why` loses the why unless this carries
    // it across too. Found by review.
    let after = table
        .get(last)
        .and_then(toml_edit::Item::as_value)
        .map(|value| value.decor().clone());
    table.insert(last, item);
    if let Some(decor) = decor
        && let Some(mut key) = table.key_mut(last)
    {
        *key.leaf_decor_mut() = decor;
    }
    if let Some(after) = after
        && let Some(value) = table.get_mut(last).and_then(toml_edit::Item::as_value_mut)
    {
        *value.decor_mut() = after;
    }

    Ok(document.to_string())
}

/// Whether a table on the way of the keys of `path` in `document` is written inline, such as
/// `aging` of `[update]` in `aging = { ... }`.
fn under_inline(document: &toml_edit::DocumentMut, path: &[String]) -> bool {
    let Some((_, parents)) = path.split_last() else {
        return false;
    };
    let mut table: &dyn toml_edit::TableLike = document.as_table();
    for parent in parents {
        match table.get(parent) {
            Some(toml_edit::Item::Value(toml_edit::Value::InlineTable(_))) => return true,
            Some(item) => match item.as_table_like() {
                Some(inner) => table = inner,
                None => return false,
            },
            None => return false,
        }
    }
    false
}

/// The value that the keys of `path` reach in `document`, through tables of any layout, or `None`
/// where they reach none.
fn value_at<'d>(
    document: &'d toml_edit::DocumentMut,
    path: &[String],
) -> Option<&'d toml_edit::Value> {
    let (last, parents) = path.split_last()?;
    let mut table: &dyn toml_edit::TableLike = document.as_table();
    for parent in parents {
        table = table.get(parent)?.as_table_like()?;
    }
    table.get(last)?.as_value()
}

/// Whether two TOML values are the same value, whatever their spelling: the quotes of a string,
/// the form of a number, the whitespace and the comments around them.
fn same_value(held: &toml_edit::Value, sent: &toml_edit::Value) -> bool {
    let read = |value: &toml_edit::Value| {
        let mut bare = value.clone();
        bare.decor_mut().clear();
        toml::from_str::<toml::Table>(&format!("value = {bare}"))
            .ok()
            .and_then(|mut table| table.remove("value"))
    };
    matches!((read(held), read(sent)), (Some(held), Some(sent)) if held == sent)
}

/// One setting taken out of a file's text, with everything else left alone, so its default
/// applies.
///
/// The lines of the setting go, from the start of its key to the end of the line where its value
/// ends, with the comment after the value. The comment lines above it stay, because they are lines
/// of their own: the text is cut by the place that the parser gives the key and the value, rather
/// than written out again from a document, whose comment above a key goes with the key. Where
/// `documented`, the default text of the file, comments out the setting in one line, that line
/// comes back in the place of the setting, unless the file still holds such a line of its own.
///
/// A setting at the top of the file, or a key of one `[table]` or of a table inside one, such as
/// `[update.aging]`, by its dotted name. The header of the table stays, also where the table is
/// then empty. A file that does not hold the setting comes back as it is. A setting that is a table
/// itself, a key of a table that the file writes as an array of tables, and a key deeper than two
/// tables are refused. A key of a table that the file writes inline or as dotted keys goes out in
/// place ([`unset_inside`]).
pub fn unset_in_text(
    file: &Path,
    text: &str,
    setting: &str,
    documented: Option<&str>,
) -> Result<String, ConfigError> {
    let document = crate::toml_text::spanned(text)
        .map_err(|error| ConfigError::invalid(file, "content", error.to_string()))?;
    let path = toml_edit::Key::parse(setting).map_err(|error| {
        ConfigError::invalid(
            file,
            setting,
            format!("is not a setting this file can hold: {error}"),
        )
    })?;
    let names: Vec<&str> = path.iter().map(toml_edit::Key::get).collect();
    let refused = |why: &str| -> ConfigError { ConfigError::invalid(file, setting, why) };
    let Some((key, parents)) = names.split_last() else {
        return Err(refused("names no key"));
    };
    let key = *key;
    if parents.len() > 2 {
        return Err(refused(
            "names a key deeper than two tables, and only a setting at the top of a file, of one \
             table or of a table inside one can be put back to its default",
        ));
    }
    // Each table on the way is a table of its own: a header, or the table that a header of a table
    // inside it makes, as `[update.aging]` makes `update`.
    let mut table = document.as_table();
    for (depth, parent) in parents.iter().enumerate() {
        match table.get(parent) {
            None => return Ok(text.to_string()),
            Some(toml_edit::Item::Table(inner)) if !inner.is_dotted() => table = inner,
            // A table that the file writes inline or as dotted keys, as `update = { ... }` or
            // `aging = { refresh_interval = "3d" }` under `[update]`: the key goes out of it in
            // place.
            Some(
                toml_edit::Item::Table(_)
                | toml_edit::Item::Value(toml_edit::Value::InlineTable(_)),
            ) => {
                return unset_inside(file, text, setting, &names);
            }
            Some(_) => {
                let place = parents[..=depth].join(".");
                return Err(refused(&format!(
                    "names a key of {place}, which this file does not write as one [{place}] \
                     table, so the key cannot be taken out alone"
                )));
            }
        }
    }
    let Some((found, item)) = table.get_key_value(key) else {
        return Ok(text.to_string());
    };
    if !item.is_value() {
        return Err(refused(
            "is a table, and only a value can be put back to its default",
        ));
    }
    let (Some(key_span), Some(value_span)) = (found.span(), item.span()) else {
        return Err(refused("has no place in the file that the parser gave"));
    };
    // From the start of the line of the key. Nothing but blanks stands before a key of a table,
    // which the check says rather than trusts.
    let mut start = text[..key_span.start].rfind('\n').map_or(0, |at| at + 1);
    // To the end of the line where the value ends. Nothing but blanks and a comment stands after a
    // value.
    let end = text[value_span.end..]
        .find('\n')
        .map_or(text.len(), |at| value_span.end + at + 1);
    // A byte order mark in front of the first line belongs to the file, not to the line, so it
    // stays.
    if start == 0 && text.starts_with('\u{feff}') {
        start = '\u{feff}'.len_utf8();
    }
    let before = &text[start..key_span.start];
    let after = text[value_span.end..end].trim();
    if !before.chars().all(|c| c == ' ' || c == '\t')
        || !(after.is_empty() || after.starts_with('#'))
    {
        return Err(refused(
            "shares its line with something else, so it cannot be taken out alone",
        ));
    }
    let line_end = if text[..end].ends_with("\r\n") {
        "\r\n"
    } else if text[..end].ends_with('\n') {
        "\n"
    } else {
        ""
    };
    let mut changed = format!("{}{}", &text[..start], &text[end..]);
    // The commented lines of the default file, a value over several lines whole, where the file
    // does not hold such a line of its own: two would leave the next `Set` no one line to bring to
    // life. A file with no line end after the setting takes the one it has elsewhere.
    if let Some(documented) = documented
        && let [Some(block)] = commented_blocks(documented, &names).as_slice()
        && commented_blocks(&changed, &names).is_empty()
    {
        let between = match (line_end, text.contains("\r\n")) {
            ("", true) => "\r\n",
            ("", false) => "\n",
            (end, _) => end,
        };
        changed.insert_str(start, &format!("{}{line_end}", block.join(between)));
    }
    // What is left reads, and its table holds every other setting and none of this one.
    let left = crate::toml_text::spanned(changed.as_str())
        .map_err(|error| ConfigError::invalid(file, "content", error.to_string()))?;
    let left_table = parents.iter().try_fold(left.as_table(), |table, parent| {
        table.get(parent).and_then(toml_edit::Item::as_table)
    });
    if !left_table.is_some_and(|left| !left.contains_key(key) && left.len() + 1 == table.len())
        || left.as_table().len() + usize::from(names.len() == 1) != document.as_table().len()
    {
        return Err(refused(
            "could not be taken out alone, and the file is left as it is",
        ));
    }
    Ok(changed)
}

/// The text with the key at `names` taken out of a table that the file writes inline or as
/// dotted keys inside another table, with the rest of the document as it was. A dotted table that
/// the key leaves empty stays as an empty inline table, because an empty table can mean something,
/// as an empty `[update.aging]` does. What is left reads as the old text without that one key,
/// which the check below holds, so a layout that the edit would change otherwise is refused.
fn unset_inside(
    file: &Path,
    text: &str,
    setting: &str,
    names: &[&str],
) -> Result<String, ConfigError> {
    let refused = || {
        ConfigError::invalid(
            file,
            setting,
            "could not be taken out alone, and the file is left as it is",
        )
    };
    let Some((key, parents)) = names.split_last() else {
        return Err(refused());
    };
    let Some((inner, outer)) = parents.split_last() else {
        return Err(refused());
    };
    let mut document = crate::toml_text::editable(text)
        .map_err(|error| ConfigError::invalid(file, "content", error.to_string()))?;
    let mut table: &mut dyn toml_edit::TableLike = document.as_table_mut();
    for parent in outer {
        let Some(next) = table
            .get_mut(parent)
            .and_then(toml_edit::Item::as_table_like_mut)
        else {
            return Ok(text.to_string());
        };
        table = next;
    }
    let Some(holder_item) = table.get_mut(inner) else {
        return Ok(text.to_string());
    };
    let dotted = holder_item
        .as_table()
        .is_some_and(toml_edit::Table::is_dotted);
    let Some(holder) = holder_item.as_table_like_mut() else {
        return Ok(text.to_string());
    };
    match holder.get(key) {
        None => return Ok(text.to_string()),
        Some(item) if !item.is_value() || item.is_inline_table() => {
            return Err(ConfigError::invalid(
                file,
                setting,
                "is a table, and only a value can be put back to its default",
            ));
        }
        Some(_) => {}
    }
    holder.remove(key);
    if dotted && holder.is_empty() {
        *holder_item = toml_edit::value(toml_edit::InlineTable::new());
    }
    let changed = splice(text, &document.to_string());
    let read = |text: &str| toml::from_str::<toml::Table>(text).ok();
    let (Some(mut before), Some(after)) = (read(text), read(&changed)) else {
        return Err(refused());
    };
    let mut at = &mut before;
    for parent in parents {
        let Some(toml::Value::Table(inner)) = at.get_mut(*parent) else {
            return Err(refused());
        };
        at = inner;
    }
    at.remove(*key);
    if before != after {
        return Err(refused());
    }
    Ok(changed)
}

/// The text of a key set to `value` under a table that the file writes inline, such as
/// `aging = { refresh_interval = "3d" }` under `[update]`, in place, with the rest of the document
/// as it was. A table on the way that the file does not hold is made inline. What comes back reads
/// as the old text with that one key set, which the check below holds.
fn set_inside(
    file: &Path,
    text: &str,
    setting: &str,
    path: &[String],
    value: &str,
) -> Result<String, ConfigError> {
    let refused = || {
        ConfigError::invalid(
            file,
            setting,
            "could not be written in its table, and the file is left as it is",
        )
    };
    let read = |text: &str| toml::from_str::<toml::Table>(text).ok();
    let sent = read(&format!("value = {value}"))
        .and_then(|mut table| table.remove("value"))
        .ok_or_else(refused)?;
    let Some((last, parents)) = path.split_last() else {
        return Err(refused());
    };
    let mut document = crate::toml_text::editable(text)
        .map_err(|error| ConfigError::invalid(file, "content", error.to_string()))?;
    let parsed = crate::toml_text::editable(&format!("value = {value}")).map_err(|_| refused())?;
    let mut new = parsed
        .get("value")
        .and_then(toml_edit::Item::as_value)
        .cloned()
        .ok_or_else(refused)?;
    let mut table: &mut dyn toml_edit::TableLike = document.as_table_mut();
    for parent in parents {
        if table.get(parent).is_none() {
            table.insert(parent, toml_edit::value(toml_edit::InlineTable::new()));
        }
        table = table
            .get_mut(parent)
            .and_then(toml_edit::Item::as_table_like_mut)
            .ok_or_else(|| {
                ConfigError::invalid(
                    file,
                    setting,
                    format!("{parent} is a value in this file, not a group of settings"),
                )
            })?;
    }
    // The blanks and the comment around the old value stay with the new one.
    if let Some(old) = table.get(last).and_then(toml_edit::Item::as_value) {
        *new.decor_mut() = old.decor().clone();
    }
    table.insert(last, toml_edit::Item::Value(new));
    let changed = splice(text, &document.to_string());
    let (Some(mut before), Some(after)) = (read(text), read(&changed)) else {
        return Err(refused());
    };
    let mut at = &mut before;
    for parent in parents {
        at = match at
            .entry(parent.clone())
            .or_insert_with(|| toml::Value::Table(toml::Table::new()))
        {
            toml::Value::Table(inner) => inner,
            _ => return Err(refused()),
        };
    }
    at.insert(last.clone(), sent);
    if before != after {
        return Err(refused());
    }
    Ok(changed)
}

/// `rewritten`, a text that `toml_edit` wrote out whole, spliced into `original`: the lines that
/// both share at the start and at the end come from `original` byte for byte, and the lines between
/// from `rewritten`, each with the line end of `original`. `toml_edit` writes `\n` alone and no
/// byte order mark, so a file of CRLF would otherwise change on every line, and a file with a mark
/// would lose it.
pub(crate) fn splice(original: &str, rewritten: &str) -> String {
    let old: Vec<&str> = original.split_inclusive('\n').collect();
    let new: Vec<&str> = rewritten.split_inclusive('\n').collect();
    // The byte order mark of the file is not part of its first line: the reader skips it, and
    // `toml_edit` writes none.
    let bare = |line: &str| {
        line.trim_start_matches('\u{feff}')
            .trim_end_matches(['\n', '\r'])
            .to_owned()
    };
    let mut start = 0;
    while start < old.len() && start < new.len() && bare(old[start]) == bare(new[start]) {
        start += 1;
    }
    let mut end = 0;
    while end < old.len() - start
        && end < new.len() - start
        && bare(old[old.len() - 1 - end]) == bare(new[new.len() - 1 - end])
    {
        end += 1;
    }
    let line_end = if original.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let mut out = String::with_capacity(original.len() + rewritten.len());
    for line in &old[..start] {
        out.push_str(line);
    }
    for line in &new[start..new.len() - end] {
        out.push_str(&bare(line));
        if line.ends_with('\n') {
            out.push_str(line_end);
        }
    }
    for line in &old[old.len() - end..] {
        out.push_str(line);
    }
    if original.starts_with('\u{feff}') && !out.starts_with('\u{feff}') {
        out.insert(0, '\u{feff}');
    }
    out
}

/// Each place in `text` that comments out the setting at `path` as a default file writes it,
/// `# key = value`: at the top of the file, before the first header, for one key, and under the
/// header of the table, live or commented, for a key of a table. A key under `[[name]]` belongs to
/// no table. Each place is the block of its lines, a value over several lines whole, or `None`
/// where the commented value does not end in a value that reads.
fn commented_blocks<'t>(text: &'t str, path: &[&str]) -> Vec<Option<Vec<&'t str>>> {
    let (table, key) = match path {
        [key] => (None, *key),
        [table, key] => (Some(*table), *key),
        _ => return Vec::new(),
    };
    let lines: Vec<&str> = text.lines().collect();
    let mut under: Option<&str> = None;
    let mut found = Vec::new();
    for (at, line) in lines.iter().enumerate() {
        if let Some(name) = header_of(line) {
            under = Some(name);
            continue;
        }
        if under == table && comments_out(line, key) {
            found.push(commented_block(&lines[at..], key));
        }
    }
    found
}

/// The lines from the first of `lines` that hold the commented value of `key`, up to the line
/// where the value, with the `#` of each line taken off, reads as TOML. `None` where a line on the
/// way is not a comment, or where 64 lines do not end it.
fn commented_block<'t>(lines: &[&'t str], key: &str) -> Option<Vec<&'t str>> {
    let mut value = String::new();
    for (count, line) in lines.iter().take(64).enumerate() {
        let bare = line.trim_start_matches('\u{feff}').trim_start();
        value.push_str(bare.strip_prefix('#')?);
        value.push('\n');
        // Through the strict read too: the text of comments is any text at all, and two lines such
        // as `# a = =` and `# a.b = 1` panicked `toml_edit` 0.23.10 (`toml_text`).
        if crate::toml_text::spanned(value.as_str()).is_ok_and(|read| read.contains_key(key)) {
            return Some(lines[..=count].to_vec());
        }
    }
    None
}

/// Whether `line` comments out `key` as a default file writes it: `#`, blanks, the key, blanks
/// and `=`. The prose of a default file starts with `#:`, so it never does.
fn comments_out(line: &str, key: &str) -> bool {
    line.trim_start_matches('\u{feff}')
        .trim_start()
        .strip_prefix('#')
        .and_then(|rest| rest.trim_start().strip_prefix(key))
        .is_some_and(|after| after.trim_start().starts_with('='))
}

/// The table that `line` heads, live or commented: `zones` for `[zones]` and for `# [zones]`, and
/// `[forward]` for `[[forward]]`. A line of a list, such as `[1, 2]`, heads none.
fn header_of(line: &str) -> Option<&str> {
    let bare = line.trim_start_matches('\u{feff}').trim();
    let bare = bare.strip_prefix('#').map_or(bare, str::trim_start);
    let name = bare.strip_prefix('[')?.strip_suffix(']')?;
    let inner = name.trim_matches(['[', ']']);
    (!inner.is_empty()
        && inner
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ' ' | '"' | '\'')))
    .then_some(name)
}

/// Whether `setting`, read as a TOML key path, is `update.aging` of `zone.toml`, the one table
/// that an `Unset` takes out whole.
fn names_aging(path: &Path, setting: &str) -> bool {
    path.file_name().and_then(std::ffi::OsStr::to_str) == Some(crate::zones::META)
        && toml_edit::Key::parse(setting)
            .is_ok_and(|keys| keys.iter().map(toml_edit::Key::get).eq(["update", "aging"]))
}

/// The text with `[update.aging]` taken out whole, in any layout: a header, an inline table or
/// dotted keys. An `[update]` that holds nothing after it goes too, because the check refuses
/// `[update]` with no rule, and a bare table says nothing. A text with no aging comes back as it
/// is. What is left reads as the old text without those two tables, which the check below holds.
fn aging_out(file: &Path, text: &str, setting: &str) -> Result<String, ConfigError> {
    let refused = |why: &str| ConfigError::invalid(file, setting, why);
    let mut document = crate::toml_text::editable(text)
        .map_err(|error| ConfigError::invalid(file, "content", error.to_string()))?;
    let Some(update) = document
        .get_mut("update")
        .and_then(toml_edit::Item::as_table_like_mut)
    else {
        return Ok(text.to_string());
    };
    if update.remove("aging").is_none() {
        return Ok(text.to_string());
    }
    if update.is_empty() {
        document.remove("update");
    }
    let changed = splice(text, &document.to_string());
    let read = |text: &str| toml::from_str::<toml::Table>(text).ok();
    let (Some(mut before), Some(after)) = (read(text), read(&changed)) else {
        return Err(refused(
            "could not be taken out, and the file is left as it is",
        ));
    };
    if let Some(toml::Value::Table(update)) = before.get_mut("update") {
        update.remove("aging");
        if update.is_empty() {
            before.remove("update");
        }
    }
    if before != after {
        return Err(refused(
            "could not be taken out, and the file is left as it is",
        ));
    }
    Ok(changed)
}

/// The keys of `[update.aging]` of `zone.toml`, by their dotted names: the two intervals.
const AGING_KEYS: [&str; 2] = [
    "update.aging.no_refresh_interval",
    "update.aging.refresh_interval",
];

/// Whether `setting` is a table or an array of tables of the file at `path`, whatever the file
/// holds: a setting whose rule is `Limit::Tables`, such as `forward`, or one whose rules name keys
/// under it, such as `zones` of `server.toml`. In `zone.toml`, `update` and `update.aging` are
/// tables, and so is any other name under `update`, but the two intervals of aging
/// ([`AGING_KEYS`]), which are keys that an `Unset` takes out. `edit_text` takes `update.aging`
/// out whole before it asks this, and sends an `Unset` of an array of tables, `update.allow`
/// among them, to `blocks`.
fn names_a_table(path: &Path, setting: &str) -> bool {
    let Ok(keys) = toml_edit::Key::parse(setting) else {
        return false;
    };
    let name = keys
        .iter()
        .map(toml_edit::Key::get)
        .collect::<Vec<_>>()
        .join(".");
    let rules: &[&[crate::rules::Rule]] = match path.file_name().and_then(std::ffi::OsStr::to_str) {
        Some(crate::server::FILE) => &[crate::server::Server::RULES, crate::zone_defaults::RULES],
        Some(crate::node::FILE) => &[crate::node::Node::RULES],
        Some(crate::blocking::FILE) => &[crate::blocking::Blocking::RULES],
        Some(crate::clients::FILE) => &[crate::clients::RULES],
        // The `[update]` table of `raw::Zone`, with its `[update.aging]`.
        Some(crate::zones::META) => {
            return name == "update"
                || (name.starts_with("update.") && !AGING_KEYS.contains(&name.as_str()));
        }
        _ => return false,
    };
    let under = format!("{name}.");
    rules.iter().flat_map(|rules| rules.iter()).any(|rule| {
        rule.setting.starts_with(&under)
            || (rule.setting == name
                && rule
                    .limits
                    .iter()
                    .any(|limit| matches!(limit, crate::rules::Limit::Tables(_))))
    })
}

/// Refuse an `Unset` of `setting` that the file at `path` does not hold, where the file is one
/// whose settings this build reads and `setting` is none of them: the refusal that a `Set` of it
/// meets when the file is checked. The file is read with the setting alone in it, through the
/// same `deny_unknown_fields`, and only that refusal counts. A value of another type says the
/// setting is known.
fn check_known(file: &Path, path: &Path, setting: &str) -> Result<(), ConfigError> {
    let Ok(keys) = toml_edit::Key::parse(setting) else {
        return Ok(());
    };
    let mut probe = toml_edit::Table::new();
    probe.set_implicit(true);
    let mut item = toml_edit::value(0);
    for key in keys.iter().skip(1).rev() {
        let mut table = toml_edit::Table::new();
        table.insert(key.get(), item);
        item = toml_edit::Item::Table(table);
    }
    if let Some(first) = keys.first() {
        probe.insert(first.get(), item);
    }
    let text = toml_edit::DocumentMut::from(probe).to_string();
    let name = path.file_name().and_then(std::ffi::OsStr::to_str);
    let refused = match name {
        Some(crate::node::FILE) => toml::from_str::<crate::raw::Node>(&text).err(),
        Some(crate::server::FILE) => toml::from_str::<crate::raw::Server>(&text).err(),
        Some(crate::blocking::FILE) => toml::from_str::<crate::raw::Blocking>(&text).err(),
        Some(crate::clients::FILE) => toml::from_str::<crate::raw::Clients>(&text).err(),
        Some(crate::zones::META) => toml::from_str::<crate::raw::Zone>(&text).err(),
        _ => None,
    };
    match refused {
        // The words of serde's refusal of a key that `deny_unknown_fields` does not know.
        Some(error) if error.message().starts_with("unknown field") => {
            Err(ConfigError::invalid(file, setting, error.message()))
        }
        _ => Ok(()),
    }
}

/// The commented default line for a setting, turned into the setting itself.
///
/// `None` unless exactly one line before the first table header comments out this
/// setting. One line, because two would make the choice a guess. Before the first
/// header, because a commented line under `[a_table]` documents a setting in that
/// table and not this one. The caller parses the result and edits the document
/// instead when it does not hold.
fn uncomment_default(text: &str, setting: &str, value: &str) -> Option<String> {
    let mut found = None;
    for (number, line) in text.split_inclusive('\n').enumerate() {
        // A header, live or commented, ends the top of the file.
        if header_of(line).is_some() {
            break;
        }
        // `#:` is a default file's prose, and `# key = ...` is a setting it wrote
        // out commented. Only the second is a line to bring to life.
        if !comments_out(line, setting) {
            continue;
        }
        if found.is_some() {
            return None;
        }
        found = Some(number);
    }

    let number = found?;
    let mut written = String::with_capacity(text.len() + value.len());
    // `split_inclusive` keeps each line's ending, so a file written with CRLF stays
    // that way and a file with no last newline does not grow one. Rebuilding from
    // `lines()` rewrote every ending in the file. Found by review.
    for (at, line) in text.split_inclusive('\n').enumerate() {
        if at == number {
            written.push_str(setting);
            written.push_str(" = ");
            written.push_str(value);
            written.push_str(ending(line));
        } else {
            written.push_str(line);
        }
    }
    Some(written)
}

/// The commented `# [table]` header and the commented `# key = ...` under it, turned into the table
/// and the key, in place.
///
/// `None` unless exactly one line holds the header, and at most one line between it and the next
/// header, live or commented, comments out the key. With `live`, the header is the live `[table]`
/// of a table the file holds already, and only the line of the key changes. A key with no default
/// of its own, such as `ns_ttl`, has no commented line, and only prose documents it: then the line
/// of the key goes where [`prose_place`] says, under the header that comes to life. Each line keeps the
/// ending it had, so a file written with CRLF stays that way. The caller parses the result and
/// refuses it where it holds more than the file and this one key.
fn uncomment_table_default(
    text: &str,
    table: &str,
    key: &str,
    value: &str,
    live: bool,
) -> Option<String> {
    let header = format!("[{table}]");
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    fn commented(line: &str) -> Option<&str> {
        line.trim_start().strip_prefix('#').map(str::trim)
    }
    // A comment after a commented header, as in `# [zones] # defaults`, is not part of it.
    fn without_comment(line: &str) -> &str {
        line.split_once('#')
            .map_or(line, |(before, _)| before)
            .trim()
    }
    // The header as it stands: commented where the table is not live yet, and live where it is.
    let mut headers = lines.iter().enumerate().filter(|(_, line)| match live {
        false => commented(line).map(without_comment) == Some(header.as_str()),
        true => line.trim() == header,
    });
    let (at, _) = headers.next()?;
    if headers.next().is_some() {
        return None;
    }
    let mut found = None;
    for (number, line) in lines.iter().enumerate().skip(at + 1) {
        if header_of(line).is_some() {
            break;
        }
        if !comments_out(line, key) {
            continue;
        }
        if found.is_some() {
            return None;
        }
        found = Some(number);
    }
    // In place of the line at `number`, or as a new line before the line at `number`.
    let (number, insert) = match found {
        Some(number) => (number, false),
        None if !live => (prose_place(&lines, at, key), true),
        None => return None,
    };
    let end = match ending(lines[at]) {
        "" => "\n",
        end => end,
    };
    let mut written = String::with_capacity(text.len() + key.len() + value.len() + 4);
    let new_line = |written: &mut String, next: Option<&&str>| {
        if !written.is_empty() && !written.ends_with('\n') {
            written.push_str(end);
        }
        written.push_str(&format!("{key} = {value}{end}"));
        // A blank line keeps the key apart from the prose below it, as the file sets each
        // setting apart.
        if next.is_some_and(|next| !next.trim().is_empty()) {
            written.push_str(end);
        }
    };
    for (line_at, line) in lines.iter().enumerate() {
        if insert && line_at == number {
            new_line(&mut written, Some(line));
        }
        if line_at == at && !live {
            // The header comes to life with the comment after it, if it has one.
            let bare = line.trim_start().strip_prefix('#').unwrap_or(line);
            written.push_str(bare.trim_start());
        } else if line_at == number && !insert {
            written.push_str(key);
            written.push_str(" = ");
            written.push_str(value);
            written.push_str(ending(line));
        } else {
            written.push_str(line);
        }
    }
    if insert && number == lines.len() {
        new_line(&mut written, None);
    }
    Some(written)
}

/// Where the new line of `key` goes in the table whose commented header is line `at` of `lines`,
/// where no commented line documents the key: after the one `#:` paragraph of the table that names
/// `key = ` and the blank line under it, as the file sets out every setting, and else right under
/// the header. A paragraph is a run of `#:` lines, so one that names the key on two of its lines
/// is one paragraph. A key named by two paragraphs, or by none, goes under the header.
fn prose_place(lines: &[&str], at: usize, key: &str) -> usize {
    let Some((after, end)) = paragraph_end(lines, at + 1, key) else {
        return at + 1;
    };
    match lines.get(after) {
        Some(blank) if after < end && blank.trim().is_empty() => after + 1,
        _ => after,
    }
}

/// The line right after the one `#:` paragraph that names `key = ` among the lines from `from` to
/// the next header, live or commented, and the line of that header, or the end. `None` where two
/// paragraphs name the key, or none. [`prose_place`] reads it for a table, from the line under its
/// header, and [`under_prose`] for the top of a file, from its first line.
fn paragraph_end(lines: &[&str], from: usize, key: &str) -> Option<(usize, usize)> {
    let end = lines
        .iter()
        .enumerate()
        .skip(from)
        .find(|(_, line)| header_of(line).is_some())
        .map_or(lines.len(), |(number, _)| number);
    let prose = |number: &usize| lines[*number].starts_with("#:");
    // The first line of the paragraph of each line that names the key.
    let mut starts: Vec<usize> = (from..end)
        .filter(|number| names_in_prose(lines[*number], key))
        .map(|number| {
            (from..=number)
                .rev()
                .take_while(prose)
                .last()
                .unwrap_or(number)
        })
        .collect();
    starts.dedup();
    let [start] = starts[..] else {
        return None;
    };
    Some((
        (start..end).find(|number| !prose(number)).unwrap_or(end),
        end,
    ))
}

/// The text with the line `setting = value` right under the one `#:` paragraph before the first
/// header that names `setting = `, for a setting at the top of the file that only prose documents,
/// such as `forwarder_timeout_ms` of the file as it ships. No blank line is added, so a `null` of
/// the setting, which cuts its line and nothing else, gives back the file as it was. The line takes
/// the ending of the paragraph, so a file written with CRLF stays that way. `None` where no one
/// paragraph names the setting, or where the paragraph ends the file with no line end: the caller
/// then edits the document. The caller parses the result
/// and refuses it where it holds more than the file and this one setting.
fn under_prose(text: &str, setting: &str, value: &str) -> Option<String> {
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let (number, _) = paragraph_end(&lines, 0, setting)?;
    let end = match number.checked_sub(1).map(|above| ending(lines[above])) {
        Some(end) if !end.is_empty() => end,
        _ => "\n",
    };
    // A paragraph that ends the file with no line end would need one added, and a `null` would
    // leave it there. The document edit takes that case, as it did before.
    if number
        .checked_sub(1)
        .is_some_and(|above| ending(lines[above]).is_empty())
    {
        return None;
    }
    let mut written = String::with_capacity(text.len() + setting.len() + value.len() + 4);
    for line in &lines[..number] {
        written.push_str(line);
    }
    written.push_str(&format!("{setting} = {value}{end}"));
    for line in &lines[number..] {
        written.push_str(line);
    }
    Some(written)
}

/// Whether `line` is prose of a default file, `#:`, that names `key = ` as a whole key: the sign
/// before it is none of those a key holds, so `old-ns_ttl = 60` does not name `ns_ttl`.
fn names_in_prose(line: &str, key: &str) -> bool {
    let Some(prose) = line.strip_prefix("#:") else {
        return false;
    };
    let pattern = format!("{key} = ");
    prose.match_indices(&pattern).any(|(found, _)| {
        prose[..found].chars().next_back().is_none_or(|before| {
            !(before.is_ascii_alphanumeric() || matches!(before, '_' | '-' | '.'))
        })
    })
}

/// Whether the rewritten file holds what it held, plus the table `table` with the one key `key`.
/// The check of [`uncomment_table_default`], for the reason [`only_this_setting_arrived`] gives:
/// a setting that the uncommented header takes from the top level shows here as a missing key.
/// Where the file held `table` with no header, for the tables under it (see [`holds_only_tables`]),
/// the table now holds those tables and the key.
fn only_this_table_key_arrived(
    before: &toml_edit::DocumentMut,
    after: &toml_edit::DocumentMut,
    table: &str,
    key: &str,
) -> bool {
    if let Some(held) = before.get(table).and_then(toml_edit::Item::as_table) {
        return one_key_joined(held, before, after, table, key);
    }
    only_this_setting_arrived(before, after, table)
        && after
            .get(table)
            .and_then(toml_edit::Item::as_table)
            .is_some_and(|inner| inner.len() == 1 && inner.get(key).is_some())
}

/// The text with a header of `table` and the line `key = value` right above the first live block
/// of a table or a list of tables under `table`, such as `[[zones.transfer.allow]]`, and a blank
/// line between. The text above the block stays as it is, a banner included. `None` where no live
/// header of the file names a table under `table`. The caller parses the result and refuses it
/// where it holds more than the file and this one key.
fn header_above_blocks(text: &str, table: &str, key: &str, value: &str) -> Option<String> {
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let at = lines.iter().position(|line| {
        !line.trim_start().starts_with('#')
            && header_of(line)
                .map(|name| name.trim_matches(['[', ']']))
                .and_then(|name| toml_edit::Key::parse(name).ok())
                .is_some_and(|keys| keys.len() > 1 && keys[0].get() == table)
    })?;
    let end = match ending(lines[at]) {
        "" => "\n",
        end => end,
    };
    let mut written = String::with_capacity(text.len() + table.len() + key.len() + value.len() + 8);
    for line in &lines[..at] {
        written.push_str(line);
    }
    written.push_str(&format!("[{table}]{end}{key} = {value}{end}{end}"));
    for line in &lines[at..] {
        written.push_str(line);
    }
    Some(written)
}

/// Whether `item` is a table with no header of its own that holds only tables and lists of
/// tables, such as `zones` in a file whose only line of it is `[[zones.transfer.allow]]`.
fn holds_only_tables(item: &toml_edit::Item) -> bool {
    item.as_table().is_some_and(|table| {
        table.is_implicit()
            && table
                .iter()
                .all(|(_, inner)| inner.is_table() || inner.is_array_of_tables())
    })
}

/// Whether the rewritten file holds what it held, with the one key `key` added to the live table
/// `table`, which held `live` before.
fn one_key_joined(
    live: &toml_edit::Table,
    before: &toml_edit::DocumentMut,
    after: &toml_edit::DocumentMut,
    table: &str,
    key: &str,
) -> bool {
    let same_top = after.as_table().len() == before.as_table().len()
        && after
            .as_table()
            .iter()
            .all(|(name, _)| before.get(name).is_some());
    same_top
        && after
            .get(table)
            .and_then(toml_edit::Item::as_table)
            .is_some_and(|inner| {
                inner.len() == live.len() + 1
                    && inner.get(key).is_some()
                    && live.iter().all(|(name, _)| inner.get(name).is_some())
            })
}

/// Whether the rewritten file holds what it held, plus this one setting.
///
/// The check on the one write that builds text rather than editing a document. Text can
/// hold anything, and a document edit cannot: a line break in the middle of what is written
/// puts a second setting, or a table header, on the next line.
///
/// The value check in [`set_in_text`] refuses every payload that reaches this today, which
/// review pointed out. This is here for the writing rather than for the payload, so a later
/// change to what gets written cannot quietly add a key. Its own test calls it directly, so
/// it is not an arm nobody exercises.
///
/// The keys and not the values, because a value is what the change is there to alter. The
/// top level alone, because [`uncomment_default`] writes above the first table header, so
/// anything it splices arrives there.
fn only_this_setting_arrived(
    before: &toml_edit::DocumentMut,
    after: &toml_edit::DocumentMut,
    setting: &str,
) -> bool {
    after.as_table().len() == before.as_table().len() + 1
        && after
            .as_table()
            .iter()
            .all(|(key, _)| key == setting || before.get(key).is_some())
}

/// What a line ends with, which is nothing at the end of a file.
fn ending(line: &str) -> &'static str {
    if line.ends_with("\r\n") {
        "\r\n"
    } else if line.ends_with('\n') {
        "\n"
    } else {
        ""
    }
}
