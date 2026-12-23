//! An array of tables replaced whole, as `[[name]]` blocks.
//!
//! A `Set` of a setting whose rule is `Limit::Tables`, such as `forward`, carries the whole list as
//! TOML text, `[{ suffix = "lan", to = ["192.168.1.1"] }]`, and an `Unset` of it carries none. The
//! text keeps every byte outside the blocks of the setting. The n-th block is written where the
//! n-th block of the file stood, so the comment lines above it stay, and the lines inside it go. A
//! list equal to the one of the file after the check keeps the file as it is.
//!
//! An array inside a table, such as `[[transfer.allow]]` of `zone.toml`, goes by its dotted name.
//! Where its table means something with no entry in it, an empty list keeps that table and an
//! `Unset` takes it out.

use std::path::Path;

use crate::error::ConfigError;
use crate::rules::{ArrayOfTables, Emptied, Same};

/// The array of tables that `setting` names in the file at `path`, if it names one. The setting is
/// read as a TOML key path, so `"forward"` in quotes names it too, and `"zones".transfer.allow`
/// names `zones.transfer.allow`.
pub(super) fn array_of(path: &Path, setting: &str) -> Option<&'static ArrayOfTables> {
    crate::rules::array_named(path, setting)
}

/// The text of a file with every block of `array` replaced by the entries of `value`, a TOML list
/// of tables, or taken out where `value` is `None` or an empty list, with the table that holds the
/// array as [`ArrayOfTables::emptied`] says. Where the entries check to those of the file, the text
/// comes back as it is.
pub(super) fn replace_blocks(
    file: &Path,
    text: &str,
    array: &ArrayOfTables,
    value: Option<&str>,
) -> Result<String, ConfigError> {
    let changed = blocks_in_text(file, text, array, value, Defaults::LeftOut)?;
    // The check reads some keys by their presence, as `exceptions` on an allow source, whose
    // default the blocks leave out. So the entries as they were sent, with every key they wrote,
    // are checked too, before anything compares with the file. A refusal of them alone is the
    // answer, so one request gets one answer whatever the file held before.
    let sent = blocks_in_text(file, text, array, value, Defaults::AsSent)?;
    if sent != changed
        && let Some(refused) = refusal_of(file, &sent, array)
        && refusal_of(file, &changed, array).is_none()
    {
        return Err(refused);
    }
    if changed != text && same_tables(file, text, &changed, array) {
        return Ok(text.to_string());
    }
    Ok(changed)
}

/// Whether the two texts of the file hold the same entries of `array` after the check of the
/// file, which reads one value from many spellings: `10.0.0.1` and `10.0.0.1:53` in `to`, an
/// `until` with any offset. A text that the check refuses holds no entries that equal any.
fn same_tables(file: &Path, old: &str, new: &str, array: &ArrayOfTables) -> bool {
    match array.same {
        Same::Server(same) => {
            let checked = |text: &str| {
                toml::from_str::<crate::raw::Server>(text)
                    .ok()
                    .and_then(|raw| server_of(raw, file).ok())
            };
            match (checked(old), checked(new)) {
                (Some(old), Some(new)) => same(&old, &new),
                _ => false,
            }
        }
        Same::Blocking(same) => {
            let checked = |text: &str| {
                toml::from_str::<crate::raw::Blocking>(text)
                    .ok()
                    .and_then(|raw| crate::Blocking::validate(raw, file).ok())
            };
            match (checked(old), checked(new)) {
                (Some(old), Some(new)) => same(&old, &new),
                _ => false,
            }
        }
        Same::Zone(same) => {
            let checked = |text: &str| {
                let raw = toml::from_str::<crate::raw::Zone>(text).ok()?;
                let meta = crate::zones::validate_meta(&raw, file).ok()?;
                crate::zones::overrides_of(&raw, &meta, file).ok()
            };
            match (checked(old), checked(new)) {
                (Some(old), Some(new)) => same(&old, &new),
                _ => false,
            }
        }
        Same::ZonePolicy(same) => match (zone_policy_of(file, old), zone_policy_of(file, new)) {
            (Ok(old), Ok(new)) => same(old.as_ref(), new.as_ref()),
            _ => false,
        },
        Same::Clients(same) => {
            let checked = |text: &str| {
                toml::from_str::<crate::raw::Clients>(text)
                    .ok()
                    .and_then(|raw| crate::clients::validate(raw, file).ok())
            };
            match (checked(old), checked(new)) {
                (Some(old), Some(new)) => same(&old, &new),
                _ => false,
            }
        }
    }
}

/// The checked `server.toml` of `raw`, with the routes of its forwarders left to the check of the
/// set, which the write runs after this with the `node.toml` of its set: an entry of `[[forward]]`
/// reads the same on every route, and the refusal of a route is the same for the text as sent and
/// as changed.
fn server_of(raw: crate::raw::Server, file: &Path) -> Result<crate::Server, ConfigError> {
    crate::Server::validate_deferred(raw, file, crate::cross_file::Judged::New)
}

/// What the check of the file says of `text`, where it refuses it. A text that is not TOML is
/// left to the write path, which refuses it with its line.
fn refusal_of(file: &Path, text: &str, array: &ArrayOfTables) -> Option<ConfigError> {
    match array.same {
        Same::Server(_) => toml::from_str::<crate::raw::Server>(text)
            .ok()
            .and_then(|raw| server_of(raw, file).err()),
        Same::Blocking(_) => toml::from_str::<crate::raw::Blocking>(text)
            .ok()
            .and_then(|raw| crate::Blocking::validate(raw, file).err()),
        Same::Zone(_) => toml::from_str::<crate::raw::Zone>(text)
            .ok()
            .and_then(|raw| {
                crate::zones::validate_meta(&raw, file)
                    .and_then(|meta| crate::zones::overrides_of(&raw, &meta, file))
                    .err()
            }),
        Same::ZonePolicy(_) => zone_policy_of(file, text).err().flatten(),
        Same::Clients(_) => toml::from_str::<crate::raw::Clients>(text)
            .ok()
            .and_then(|raw| crate::clients::validate(raw, file).err()),
    }
}

/// The checked update policy of the `zone.toml` text `text`, `None` where it names no rule, after
/// the checks of the file that the policy needs: the name and the kind first, then the values over
/// `[zones]`. `Err(None)` for a text that is not TOML of a zone, which the write path refuses with
/// its line, and `Err(Some(_))` for a refusal of the check.
fn zone_policy_of(
    file: &Path,
    text: &str,
) -> Result<Option<zone::UpdatePolicy>, Option<ConfigError>> {
    let raw = toml::from_str::<crate::raw::Zone>(text).map_err(|_| None)?;
    let meta = crate::zones::validate_meta(&raw, file).map_err(Some)?;
    let policy = crate::zones::policy_of(&raw, file, meta.apex()).map_err(Some)?;
    crate::zones::overrides_of(&raw, &meta, file).map_err(Some)?;
    Ok(policy)
}

/// Which keys at their default a block keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Defaults {
    /// What the file is written with: a key at its default is left out, unless the block at the
    /// same place of the file wrote it and its rule does not leave it out there too.
    LeftOut,
    /// Every key that the entry sent, for the check of what was sent.
    AsSent,
}

/// The place of one block in the text: where the comment lines above it start, where its header
/// line starts, and the end of the line where its last value ends.
struct Place {
    above: usize,
    start: usize,
    end: usize,
}

/// The text with the blocks of `array` written from `value`, before the comparison with the
/// check. The keys of each block come in the order of the rules of its table, and a key at the
/// default of its rule is left out, unless the block at the same place of the file wrote it. A key
/// that no rule names is refused.
///
/// An array inside a table, such as `zones.transfer.allow`, is found under the tables that its
/// dotted name walks, each of which the file writes as a table: a header or dotted keys. An
/// `allow = []` written as a value goes where a block takes its place, and so does the header of
/// the table that holds the array where [`Emptied::KeepsTable`] takes it out.
fn blocks_in_text(
    file: &Path,
    original: &str,
    array: &ArrayOfTables,
    value: Option<&str>,
    defaults: Defaults,
) -> Result<String, ConfigError> {
    let setting = array.setting;
    let path: Vec<&str> = setting.split('.').collect();
    let (name, parents) = path.split_last().unwrap_or((&setting, &[]));
    let refused = |why: &str| -> ConfigError { ConfigError::invalid(file, setting, why) };
    // The value and its keys of a list of rules of a transfer are text of a setting of transfers
    // over TLS, so its refusals repeat neither.
    let xot = crate::xot_input::at_place(setting);
    let entries = match value {
        None => Vec::new(),
        Some(value) => entries_of(value).ok_or_else(|| match xot {
            true => refused(crate::xot_input::WORDS),
            false => refused(&format!(
                "is a list of [[{setting}]] tables, so it takes a list of tables, and {value} is \
                 not one"
            )),
        })?,
    };
    // A key that no rule of the table names is refused by its place, as the check of the file
    // would refuse it by its line.
    for (at, entry) in entries.iter().enumerate() {
        if let Some((key, _)) = entry
            .iter()
            .find(|(key, _)| !array.keys.iter().any(|rule| rule.setting == *key))
        {
            let names: Vec<&str> = array.keys.iter().map(|rule| rule.setting).collect();
            // The key is text of the request, so it goes in the problem, which the caller who
            // sent it reads, and the setting names the place alone: the summary of a log line
            // names the setting.
            let problem = match xot {
                true => String::from(crate::xot_input::WORDS),
                false => format!(
                    "holds the key {key:?}, which is not a key of a [[{setting}]] block. A block \
                     takes {}",
                    names.join(", ")
                ),
            };
            return Err(ConfigError::invalid(
                file,
                &format!("{setting}[{at}]"),
                problem,
            ));
        }
    }
    let not_blocks = || {
        refused(&format!(
            "is written in this file as something other than [[{setting}]] blocks, so it is not \
             replaced here. Send the whole file"
        ))
    };
    // A table of the way written inline, as `update = { allow = [...], aging = {...} }`: for an
    // array whose bare table goes, the list is written in place, inline too.
    if array.emptied == Emptied::BareTableGoes
        && let Some(written) = inline_in_text(file, original, array, &entries)?
    {
        return Ok(written);
    }
    let parse = |text: &str| {
        crate::toml_text::spanned(text.to_string())
            .map_err(|error| ConfigError::invalid(file, "content", error.to_string()))
    };

    // The lines that go before the blocks are placed: an `allow = []` that blocks or an `Unset`
    // replace, and the header of the table that holds the array where an `Unset` takes it out.
    let keeps_table = array.emptied == Emptied::KeepsTable;
    let first = parse(original)?;
    let holder = holder_of(first.as_table(), parents).map_err(|()| not_blocks())?;
    let mut cuts = Vec::new();
    // Whether the table that holds the array keeps a header or a dotted key of its own.
    let mut held = false;
    if let Some(holder) = holder {
        match holder.get(name) {
            None | Some(toml_edit::Item::ArrayOfTables(_)) => {}
            // An inline `forward = []` and an empty list sent hold the same nothing. Under a
            // table, the line gives way to the blocks, as `allow = []` of `[transfer]` does; at
            // the top of a file it is refused below, as it was before arrays under a table.
            Some(toml_edit::Item::Value(toml_edit::Value::Array(inline))) if inline.is_empty() => {
                if entries.is_empty() && (value.is_some() || !keeps_table) {
                    return Ok(original.to_string());
                }
                if parents.is_empty() {
                    return Err(not_blocks());
                }
                cuts.push(
                    inline
                        .span()
                        .and_then(|span| line_of(original, span, Before::Key))
                        .ok_or_else(not_blocks)?,
                );
            }
            // A list of inline tables under a table, as `allow = [{ from = [...] }]` of
            // `[update]`, gives way to the blocks too, so a list that a read gave goes back. One
            // that checks to the list of the file keeps the text, as blocks do.
            Some(toml_edit::Item::Value(toml_edit::Value::Array(inline)))
                if !parents.is_empty() && inline.iter().all(toml_edit::Value::is_inline_table) =>
            {
                cuts.push(
                    inline
                        .span()
                        .and_then(|span| line_of(original, span, Before::Key))
                        .ok_or_else(not_blocks)?,
                );
            }
            Some(_) => return Err(not_blocks()),
        }
        held = !parents.is_empty() && !holder.is_implicit() && !holder.is_dotted();
        // A header with nothing under it but the array, which the blocks leave empty.
        let bare = array.emptied == Emptied::BareTableGoes
            && entries.is_empty()
            && holder.iter().all(|(key, _)| key == *name);
        if held && (bare || keeps_table && value.is_none()) {
            cuts.push(
                holder
                    .span()
                    .and_then(|span| line_of(original, span, Before::Blanks))
                    .ok_or_else(not_blocks)?,
            );
            held = false;
        }
    }
    let mut prepared = String::with_capacity(original.len());
    let mut at = 0;
    cuts.sort_by_key(|cut| cut.start);
    for cut in &cuts {
        prepared.push_str(&original[at..cut.start.max(at)]);
        at = at.max(cut.end);
    }
    prepared.push_str(&original[at..]);
    let text = prepared.as_str();

    let document = parse(text)?;
    let old: Vec<&toml_edit::Table> = match holder_of(document.as_table(), parents)
        .map_err(|()| not_blocks())?
        .and_then(|holder| holder.get(name))
    {
        None => Vec::new(),
        Some(toml_edit::Item::ArrayOfTables(blocks)) => blocks.iter().collect(),
        Some(_) => return Err(not_blocks()),
    };
    let places = old
        .iter()
        .map(|table| place_of(text, table))
        .collect::<Option<Vec<Place>>>()
        .ok_or_else(|| {
            refused(&format!(
                "has a [[{setting}]] block that holds a table of its own, so the blocks are not \
                 replaced here. Send the whole file"
            ))
        })?;
    let line_end = crate::edit::line_end_of(&crate::edit::lines_of(text));
    let mut blocks: Vec<String> = entries
        .iter()
        .enumerate()
        .map(|(at, entry)| block_of(array, entry, old.get(at).copied(), line_end, defaults))
        .collect();
    // An empty list of an array whose table means something keeps that table: where the file holds
    // no header of it, its header goes where the first block stood, or at the end.
    if keeps_table && value.is_some() && blocks.is_empty() && !held {
        blocks.push(format!("[{}]{line_end}", header(parents)));
    }

    // New blocks past the old ones go after the last of them where a table follows it, and at the
    // end of the file where none does, so a comment below the last block stays below the blocks.
    let insert_after_last = places
        .last()
        .is_some_and(|last| header_after(document.as_table(), last.end));
    let mut changed = String::with_capacity(text.len());
    let mut at = 0;
    for (index, place) in places.iter().enumerate() {
        if let Some(block) = blocks.get(index) {
            changed.push_str(&text[at..place.start]);
            changed.push_str(block);
        } else if index == 0 {
            // An array that becomes empty keeps the comments above its first block, and drops the
            // blank lines right above it, which a write of the first block added.
            let kept = &text[at..place.start];
            changed.push_str(&kept[..before_blank_lines(kept)]);
        } else {
            changed.push_str(&text[at..place.above.max(at)]);
        }
        at = place.end;
        if insert_after_last && index + 1 == places.len() {
            for block in blocks.iter().skip(places.len()) {
                changed.push_str(line_end);
                changed.push_str(block);
            }
        }
    }
    changed.push_str(&text[at..]);
    if !insert_after_last {
        for block in blocks.iter().skip(places.len()) {
            if !changed.trim_start_matches('\u{feff}').is_empty() {
                if !changed.ends_with('\n') {
                    changed.push_str(line_end);
                }
                changed.push_str(line_end);
            }
            changed.push_str(block);
        }
    }

    // What is written reads as the old file with this one setting holding the blocks, and holds
    // every other value as it was. A table that holds nothing but the array reads as no table on
    // either side, so the header that an empty list keeps or an `Unset` takes out is the setting's.
    let written = |text: &str| toml::from_str::<toml::Table>(text).ok();
    let wanted = written(&blocks.concat()).and_then(|mut table| take(&mut table, &path));
    let (Some(mut before), Some(mut after)) = (written(original), written(&changed)) else {
        return Err(refused(
            "could not be written as blocks, and the file is left as it is",
        ));
    };
    // An array whose table means something leaves that table after an empty list, and no table
    // after an `Unset`, where a key of another table under it would keep it.
    if keeps_table {
        let holds = |table: &toml::Table| {
            let mut at = table;
            parents.iter().all(|part| match at.get(*part) {
                Some(toml::Value::Table(inner)) => {
                    at = inner;
                    true
                }
                _ => false,
            })
        };
        if holds(&after) != value.is_some() {
            return Err(refused(
                "could not be written as blocks, and the file is left as it is",
            ));
        }
    }
    take(&mut before, &path);
    let same = match (take(&mut after, &path), wanted) {
        (Some(left), Some(right)) => same_toml(&left, &right),
        (left, right) => left.is_none() && right.is_none(),
    };
    if !same || !same_toml_tables(&after, &before) {
        return Err(refused(
            "could not be written as blocks, and the file is left as it is",
        ));
    }
    Ok(changed)
}

/// The text with the array `array` written as an inline list of `entries` where a table on its way
/// is written inline, such as `update = { allow = [...] }`, with the rest of the document as it was.
/// An empty list takes the list out, and a table that it leaves with nothing goes too, as a bare
/// header does. `None` where no table on the way is inline. What comes back reads as the old text
/// with the array replaced, which the check below holds.
fn inline_in_text(
    file: &Path,
    original: &str,
    array: &ArrayOfTables,
    entries: &[toml_edit::InlineTable],
) -> Result<Option<String>, ConfigError> {
    let setting = array.setting;
    let path: Vec<&str> = setting.split('.').collect();
    let Some((name, parents)) = path.split_last() else {
        return Ok(None);
    };
    let refused = || {
        ConfigError::invalid(
            file,
            setting,
            "could not be written in its inline table, and the file is left as it is",
        )
    };
    let mut document = crate::toml_text::editable(original)
        .map_err(|error| ConfigError::invalid(file, "content", error.to_string()))?;
    // The first table of the way that is inline, by its depth.
    let mut inline_at = None;
    let mut table: &dyn toml_edit::TableLike = document.as_table();
    for (depth, parent) in parents.iter().enumerate() {
        match table.get(parent) {
            Some(toml_edit::Item::Value(toml_edit::Value::InlineTable(_))) => {
                inline_at = Some(depth);
                break;
            }
            Some(item) => match item.as_table_like() {
                Some(inner) => table = inner,
                None => return Ok(None),
            },
            None => return Ok(None),
        }
    }
    let Some(depth) = inline_at else {
        return Ok(None);
    };
    let mut list = toml_edit::Array::new();
    for entry in entries {
        list.push(entry.clone());
    }
    // Walk again, to the table that holds the array, and keep the table above it.
    fn walk<'d>(
        table: &'d mut dyn toml_edit::TableLike,
        parents: &[&str],
    ) -> Option<&'d mut dyn toml_edit::TableLike> {
        match parents.split_first() {
            None => Some(table),
            Some((first, rest)) => walk(table.get_mut(first)?.as_table_like_mut()?, rest),
        }
    }
    let (holder_parents, holder_name) = (&parents[..parents.len() - 1], parents[parents.len() - 1]);
    let above = walk(document.as_table_mut(), holder_parents).ok_or_else(refused)?;
    let holder = above.get_mut(holder_name).ok_or_else(refused)?;
    if entries.is_empty() {
        crate::edit::remove_key(holder, name);
        let empty = holder
            .as_table_like()
            .is_some_and(toml_edit::TableLike::is_empty);
        if empty && depth + 1 == parents.len() {
            above.remove(holder_name);
        }
    } else {
        let holder = holder.as_table_like_mut().ok_or_else(refused)?;
        let mut new = toml_edit::Value::Array(list.clone());
        // The new list takes the place of the old one under the same key, because `insert` makes
        // the key anew, without the line break and the comment before it.
        match holder.get_mut(name) {
            Some(slot) => {
                if let Some(old) = slot.as_value() {
                    *new.decor_mut() = old.decor().clone();
                }
                *slot = toml_edit::Item::Value(new);
            }
            None => {
                holder.insert(name, toml_edit::Item::Value(new));
            }
        }
    }
    let written = list;
    let changed = crate::edit::splice(original, &document.to_string());
    let read = |text: &str| toml::from_str::<toml::Table>(text).ok();
    let (Some(mut before), Some(mut after)) = (read(original), read(&changed)) else {
        return Err(refused());
    };
    let wanted = read(&format!("value = {written}")).and_then(|mut table| table.remove("value"));
    take(&mut before, &path);
    let got = take(&mut after, &path);
    let same = match (got, wanted) {
        (Some(got), Some(wanted)) if !entries.is_empty() => same_toml(&got, &wanted),
        (None, _) => entries.is_empty(),
        _ => false,
    };
    if !same || !same_toml_tables(&after, &before) {
        return Err(refused());
    }
    Ok(Some(changed))
}

/// The table under `table` that the keys of `parents` walk to, `None` where the file holds no such
/// table, and `Err` where one of them is written as a value, an inline table included.
fn holder_of<'d>(
    mut table: &'d toml_edit::Table,
    parents: &[&str],
) -> Result<Option<&'d toml_edit::Table>, ()> {
    for part in parents {
        match table.get(part) {
            None => return Ok(None),
            Some(toml_edit::Item::Table(inner)) => table = inner,
            Some(_) => return Err(()),
        }
    }
    Ok(Some(table))
}

/// The header of a table by its keys, each written as a key of TOML, as `zones.transfer`.
fn header(keys: &[&str]) -> String {
    let parts: Vec<String> = keys
        .iter()
        .map(|key| toml_edit::Key::new(*key).display_repr().to_string())
        .collect();
    parts.join(".")
}

/// What stands before a span on its first line, which [`line_of`] checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Before {
    /// A header: nothing but blanks.
    Blanks,
    /// A value: its key and `=`, which the parse of the document put there.
    Key,
}

/// The whole lines that `span` stands on, its line end included, where only a comment follows it
/// on its last line, and on its first line nothing but blanks precedes a header. A header and a
/// key with its value each have their lines to themselves, which the check says rather than
/// trusts. A byte order mark at the start of the text stays out of the lines, as in `place_of`.
fn line_of(
    text: &str,
    span: std::ops::Range<usize>,
    before: Before,
) -> Option<std::ops::Range<usize>> {
    let mut start = text.get(..span.start)?.rfind('\n').map_or(0, |at| at + 1);
    if start == 0 && text.starts_with('\u{feff}') {
        start = '\u{feff}'.len_utf8();
    }
    if before == Before::Blanks
        && !text
            .get(start..span.start)?
            .chars()
            .all(|c| c == ' ' || c == '\t')
    {
        return None;
    }
    let end = text
        .get(span.end..)?
        .find('\n')
        .map_or(text.len(), |at| span.end + at + 1);
    let rest = text.get(span.end..end)?.trim();
    (rest.is_empty() || rest.starts_with('#')).then_some(start..end)
}

/// Take the value at the keys of `path` out of `table`, and every table on the way that it leaves
/// with nothing in it.
fn take(table: &mut toml::Table, path: &[&str]) -> Option<toml::Value> {
    let (first, rest) = path.split_first()?;
    if rest.is_empty() {
        return table.remove(*first);
    }
    let inner = table.get_mut(*first)?.as_table_mut()?;
    let taken = take(inner, rest);
    if inner.is_empty() {
        table.remove(*first);
    }
    taken
}

/// Whether two values are the same, where a NaN is the same as a NaN: the text keeps the
/// spelling of a value, and `nan` in another setting must not refuse the blocks.
fn same_toml(left: &toml::Value, right: &toml::Value) -> bool {
    match (left, right) {
        (toml::Value::Float(left), toml::Value::Float(right)) => {
            left == right || (left.is_nan() && right.is_nan())
        }
        (toml::Value::Array(left), toml::Value::Array(right)) => {
            left.len() == right.len() && left.iter().zip(right).all(|(l, r)| same_toml(l, r))
        }
        (toml::Value::Table(left), toml::Value::Table(right)) => same_toml_tables(left, right),
        _ => left == right,
    }
}

fn same_toml_tables(left: &toml::Table, right: &toml::Table) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .all(|(key, value)| right.get(key).is_some_and(|other| same_toml(value, other)))
}

/// Whether a header of a table, or of an entry of an array of tables, starts at `at` or after it,
/// under `table`.
fn header_after(table: &toml_edit::Table, at: usize) -> bool {
    let after = |table: &toml_edit::Table| {
        table.span().is_some_and(|span| span.start >= at) || header_after(table, at)
    };
    table.iter().any(|(_, item)| match item {
        toml_edit::Item::Table(table) => after(table),
        toml_edit::Item::ArrayOfTables(blocks) => blocks.iter().any(after),
        _ => false,
    })
}

/// The length of `kept` without the lines of blanks at its end.
fn before_blank_lines(kept: &str) -> usize {
    let mut end = 0;
    let mut at = 0;
    for line in kept.split_inclusive('\n') {
        at += line.len();
        if !line.trim().is_empty() {
            end = at;
        }
    }
    end
}

/// The tables of a TOML list of tables, or `None` where `value` is not one list of inline tables
/// and nothing else.
fn entries_of(value: &str) -> Option<Vec<toml_edit::InlineTable>> {
    let parsed = crate::toml_text::editable(&format!("value = {value}")).ok()?;
    if parsed.as_table().len() != 1 {
        return None;
    }
    parsed
        .get("value")?
        .as_array()?
        .iter()
        .map(|item| item.as_inline_table().cloned())
        .collect()
}

/// Where `table` stands in `text`, or `None` where it holds a table of its own, a dotted key too.
/// The header and the last value have their lines to themselves, which the check says rather than
/// trusts.
fn place_of(text: &str, table: &toml_edit::Table) -> Option<Place> {
    let header = table.span()?;
    let mut start = text[..header.start].rfind('\n').map_or(0, |at| at + 1);
    if start == 0 && text.starts_with('\u{feff}') {
        start = '\u{feff}'.len_utf8();
    }
    if !text[start..header.start]
        .chars()
        .all(|c| c == ' ' || c == '\t')
    {
        return None;
    }
    let mut last = header.end;
    for (_, item) in table.iter() {
        last = last.max(item.as_value()?.span()?.end);
    }
    let end = text[last..]
        .find('\n')
        .map_or(text.len(), |at| last + at + 1);
    let rest = text[last..end].trim();
    if !(rest.is_empty() || rest.starts_with('#')) {
        return None;
    }
    let above = table
        .decor()
        .prefix()
        .and_then(toml_edit::RawString::span)
        .map_or(start, |prefix| prefix.start.min(start));
    Some(Place { above, start, end })
}

/// One `[[name]]` block of `entry`, each line with `line_end`.
fn block_of(
    array: &ArrayOfTables,
    entry: &toml_edit::InlineTable,
    old: Option<&toml_edit::Table>,
    line_end: &str,
    defaults: Defaults,
) -> String {
    let keys: Vec<&str> = array.setting.split('.').collect();
    let mut block = format!("[[{}]]{line_end}", header(&keys));
    let mut line = |key: &str, value: &toml_edit::Value| {
        let mut value = value.clone();
        value.decor_mut().clear();
        let key = toml_edit::Key::new(key);
        block.push_str(&format!("{} = {value}{line_end}", key.display_repr()));
    };
    for rule in array.keys {
        let Some(value) = entry.get(rule.setting) else {
            continue;
        };
        let at_default = rule
            .default
            .is_some_and(|default| same_value(value, default));
        let kept = match defaults {
            Defaults::AsSent => true,
            Defaults::LeftOut => {
                !at_default
                    || (!rule.left_out_at_default
                        && old.is_some_and(|old| old.contains_key(rule.setting)))
            }
        };
        if kept {
            line(rule.setting, value);
        }
    }
    block
}

/// Whether `value` reads as the TOML text `default`, whatever its spelling.
fn same_value(value: &toml_edit::Value, default: &str) -> bool {
    let read = |text: &str| {
        toml::from_str::<toml::Table>(&format!("value = {text}"))
            .ok()
            .and_then(|mut table| table.remove("value"))
    };
    let mut bare = value.clone();
    bare.decor_mut().clear();
    read(&bare.to_string()).is_some_and(|value| read(default) == Some(value))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod transfer_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn forward() -> &'static ArrayOfTables {
        array_of(Path::new("server.toml"), "forward").unwrap()
    }

    fn write(text: &str, value: Option<&str>) -> String {
        let file = Path::new("/c/server.toml");
        replace_blocks(file, text, forward(), value).unwrap()
    }

    /// Two texts of `[[forward]]` that check to the same entries are the same, and neither is
    /// refused, beside a named forwarder, whose route is the set's to judge.
    /// Break: check the texts with
    /// `Server::validate`, whose direct routes refuse the named entry.
    #[test]
    fn the_same_entries_beside_a_named_forwarder_are_the_same() {
        let file = Path::new("/c/server.toml");
        for forwarders in ["", "forwarders = [\"tls://dns.example\"]\n"] {
            let old =
                format!("{forwarders}[[forward]]\nsuffix = \"lab.example\"\nto = [\"10.0.0.1\"]\n");
            let new = format!(
                "{forwarders}[[forward]]\nsuffix = \"lab.example\"\nto = [\"10.0.0.1:53\"]\n"
            );
            assert!(same_tables(file, &old, &new, forward()), "{forwarders}");
            assert!(refusal_of(file, &new, forward()).is_none(), "{forwarders}");
        }
    }

    /// The text of `blocking.toml` after a `Set` of `setting` to `value`, or an `Unset` of it.
    fn blocking(text: &str, setting: &str, value: Option<&str>) -> Result<String, ConfigError> {
        let path = Path::new("blocking.toml");
        let edit = match value {
            Some(value) => crate::edit::Edit::Set {
                path,
                setting,
                value,
            },
            None => crate::edit::Edit::Unset { path, setting },
        };
        crate::edit::edit_text(Path::new("/c/blocking.toml"), text, &edit)
    }

    /// Two sources with comments above and inside, a setting before them and a block after.
    const SOURCES: &str = "refresh_hours = 12 # mine\n\n# first\n[[source]]\nid = \"a\"\n\
                           # inside\nurl = \"https://lists.example/a\"\n\n# second\n[[source]]\n\
                           id = \"b\"\nurl = \"https://lists.example/b\"\n\n[[block]]\n\
                           name = \"ads.example\"\n";

    /// The arrays of `blocking.toml` are written as blocks: the comments above a block
    /// stay by place, the comments inside a replaced block go, the blocks take the order sent,
    /// and every other value stays.
    #[test]
    fn the_sources_of_blocking_toml_are_written_as_blocks() {
        let two = r#"[{ id = "d", url = "https://lists.example/d", format = "abp" }, { url = "https://lists.example/c", id = "c", subtree = true }]"#;
        assert_eq!(
            blocking(SOURCES, "source", Some(two)).unwrap(),
            "refresh_hours = 12 # mine\n\n# first\n[[source]]\nid = \"d\"\n\
             url = \"https://lists.example/d\"\nformat = \"abp\"\n\n# second\n[[source]]\n\
             id = \"c\"\nurl = \"https://lists.example/c\"\n\n[[block]]\n\
             name = \"ads.example\"\n"
        );
        let one = r#"[{ id = "c", url = "https://lists.example/c" }]"#;
        assert_eq!(
            blocking(SOURCES, "source", Some(one)).unwrap(),
            "refresh_hours = 12 # mine\n\n# first\n[[source]]\nid = \"c\"\n\
             url = \"https://lists.example/c\"\n\n[[block]]\nname = \"ads.example\"\n"
        );
        let block = r#"[{ name = "ads.example", note = "why" }]"#;
        assert_eq!(
            blocking(SOURCES, "block", Some(block)).unwrap(),
            SOURCES.replace(
                "name = \"ads.example\"\n",
                "name = \"ads.example\"\nnote = \"why\"\n"
            )
        );
    }

    /// An `Unset` and an empty list take every source out and keep the comment above the first,
    /// and the setting and the block of the file. A list equal to the one of the file after the
    /// check, with each default written, keeps the bytes. A key that no rule names is refused.
    #[test]
    fn an_unset_of_the_sources_keeps_the_comment_above_the_first() {
        let without = "refresh_hours = 12 # mine\n\n# first\n\n[[block]]\nname = \"ads.example\"\n";
        assert_eq!(blocking(SOURCES, "source", None).unwrap(), without);
        assert_eq!(blocking(SOURCES, "source", Some("[]")).unwrap(), without);
        let same = r#"[{ id = "a", url = "https://lists.example/a", subtree = true, exceptions = "source", format = "auto" }, { id = "b", url = "https://lists.example/b" }]"#;
        assert_eq!(blocking(SOURCES, "source", Some(same)).unwrap(), SOURCES);
        let error = blocking(
            SOURCES,
            "regex",
            Some(r#"[{ pattern = "ads", nosuch = 1 }]"#),
        )
        .unwrap_err()
        .to_string();
        assert!(
            error.contains("regex[0]: holds the key \"nosuch\""),
            "{error}"
        );
    }

    /// A change of `block`, of `allow` or of `regex` alone is written as blocks of that array,
    /// and the other arrays and settings stay. A list equal to the one of the file after the
    /// check, with each default written, keeps the bytes.
    #[test]
    fn each_other_array_of_blocking_toml_is_written_alone() {
        let text = "refresh_hours = 12\n\n[[block]]\nname = \"ads.example\"\n\n\
                    [[allow]]\nname = \"ok.example\"\n\n[[regex]]\npattern = \"^ad\"\n";
        for (setting, changed, same, from, to) in [
            (
                "block",
                r#"[{ name = "track.example" }]"#,
                r#"[{ name = "ADS.example." }]"#,
                "name = \"ads.example\"",
                "name = \"track.example\"",
            ),
            (
                "allow",
                r#"[{ name = "fine.example", note = "why" }]"#,
                r#"[{ name = "ok.example" }]"#,
                "name = \"ok.example\"",
                "name = \"fine.example\"\nnote = \"why\"",
            ),
            (
                "regex",
                r#"[{ pattern = "^ad", action = "allow" }]"#,
                r#"[{ pattern = "^ad", action = "block", invert = false }]"#,
                "pattern = \"^ad\"",
                "pattern = \"^ad\"\naction = \"allow\"",
            ),
        ] {
            assert_eq!(
                blocking(text, setting, Some(changed)).unwrap(),
                text.replace(from, to),
                "{setting}"
            );
            assert_eq!(
                blocking(text, setting, Some(same)).unwrap(),
                text,
                "{setting}"
            );
        }
    }

    /// A key that no rule of a block names is refused with the key in the problem, which the
    /// caller who sent it reads, and the place alone in the setting, so the summary of a log line
    /// names no key of the request. Break: the key in the setting.
    #[test]
    fn a_key_of_a_request_stays_out_of_the_summary() {
        let sent = r#"[{ id = "ads", url = "https://lists.example/ads.txt", hunter2 = 1 }]"#;
        let Err(error) = blocking("", "source", Some(sent)) else {
            panic!("the key is refused");
        };
        assert_eq!(error.setting.as_deref(), Some("source[0]"), "{error}");
        assert!(
            error.to_string().contains("holds the key \"hunter2\""),
            "{error}"
        );
        let logged = error.logged().to_string();
        assert!(logged.contains("setting source[0]: refused"), "{logged}");
        assert!(!logged.contains("hunter2"), "{logged}");
    }

    /// A source turned back to block writes no `action`, though the block of the file wrote
    /// `action = "allow"`, so a file written back never carries `action = "block"`. The control: a
    /// `[[regex]]` keeps `action = "block"` where its block wrote the key. Break: keep the key of a
    /// source where the file wrote it, as for the other keys.
    #[test]
    fn a_source_turned_back_to_block_writes_no_action() {
        let allow = "[[source]]\nid = \"fixes\"\nurl = \"https://lists.example/f\"\n\
                     action = \"allow\"\n";
        let block = "[[source]]\nid = \"fixes\"\nurl = \"https://lists.example/f\"\n";
        for sent in [
            r#"[{ id = "fixes", url = "https://lists.example/f", action = "block" }]"#,
            r#"[{ id = "fixes", url = "https://lists.example/f" }]"#,
        ] {
            assert_eq!(
                blocking(allow, "source", Some(sent)).unwrap(),
                block,
                "{sent}"
            );
        }
        let regex = "[[regex]]\npattern = \"^ad\"\naction = \"allow\"\n";
        assert_eq!(
            blocking(
                regex,
                "regex",
                Some(r#"[{ pattern = "^ad", action = "block" }]"#)
            )
            .unwrap(),
            "[[regex]]\npattern = \"^ad\"\naction = \"block\"\n"
        );
    }

    /// The text of `clients.toml` after a `Set` of `setting` to `value`.
    fn clients(text: &str, setting: &str, value: &str) -> Result<String, ConfigError> {
        let edit = crate::edit::Edit::Set {
            path: Path::new("clients.toml"),
            setting,
            value,
        };
        crate::edit::edit_text(Path::new("/c/clients.toml"), text, &edit)
    }

    /// A change of `client` or of `group` alone is written as blocks of that array, with the
    /// comment above each block kept by place and the other array as it was. A list that the
    /// check reads as the list of the file keeps the bytes, also where its text differs: a group
    /// of `default` left out, two addresses in the other order, a name in another spelling.
    #[test]
    fn each_array_of_clients_toml_is_written_alone() {
        let text = "# the tv\n[[client]]\nname = \"tv\"\n\
                    addresses = [\"192.168.1.20\", \"192.168.1.21\"]\ngroup = \"default\"\n\n\
                    # the kids\n[[group]]\nname = \"kids\"\nsources = \"all\"\n\
                    allow = [\"ADS.example.\"]\n";
        let changed = [
            (
                "client",
                r#"[{ name = "tv", subnets = ["192.168.20.0/24"], group = "default" }]"#,
                "addresses = [\"192.168.1.20\", \"192.168.1.21\"]",
                "subnets = [\"192.168.20.0/24\"]",
            ),
            (
                "group",
                r#"[{ name = "kids", sources = "all", allow = ["ADS.example."], mode = "nxdomain" }]"#,
                "allow = [\"ADS.example.\"]\n",
                "allow = [\"ADS.example.\"]\nmode = \"nxdomain\"\n",
            ),
        ];
        for (setting, value, from, to) in changed {
            assert_eq!(
                clients(text, setting, value).unwrap(),
                text.replace(from, to),
                "{setting}"
            );
        }
        let same = [
            (
                "client",
                r#"[{ addresses = ["192.168.1.21", "192.168.1.20"], name = "tv" }]"#,
            ),
            (
                "group",
                r#"[{ name = "kids", sources = "all", blocking = true, allow = ["ads.example"] }]"#,
            ),
        ];
        for (setting, value) in same {
            assert_eq!(clients(text, setting, value).unwrap(), text, "{setting}");
        }
    }

    /// A `nan` in another setting is the same `nan` after the write, so the blocks are written
    /// rather than refused as a change of another value.
    #[test]
    fn a_nan_elsewhere_does_not_refuse_the_blocks() {
        let entry = "[{ suffix = \"lan\", to = [\"192.168.1.1\"] }]";
        assert_eq!(
            write("x = nan\n", Some(entry)),
            "x = nan\n\n[[forward]]\nsuffix = \"lan\"\nto = [\"192.168.1.1\"]\n"
        );
    }

    /// The keys come in the order of the rules, a key at its default is left out, and a key that
    /// the block at the same place wrote stays written. The rest of the file keeps its bytes, and
    /// the blocks of the other array are not touched.
    #[test]
    fn the_blocks_take_the_order_of_the_rules_and_leave_defaults_out() {
        let text = "max_retries = 4 # mine\n\n[[negative_trust_anchor]]\nsuffix = \"x.test\"\n\
                    until = 2026-10-21T08:00:00Z\n\n# home\n[[forward]]\nsuffix = \"a.lan\"\n\
                    to = [\"192.0.2.1\"]\ndnssec = \"validate\"\n";
        let sent = r#"[{ rebind_protection = true, to = ["192.0.2.2"], dnssec = "validate", suffix = "a.lan" }, { dnssec = "validate", rebind_protection = false, suffix = "b.lan", to = ["192.0.2.3"] }]"#;
        assert_eq!(
            write(text, Some(sent)),
            "max_retries = 4 # mine\n\n[[negative_trust_anchor]]\nsuffix = \"x.test\"\n\
             until = 2026-10-21T08:00:00Z\n\n# home\n[[forward]]\nsuffix = \"a.lan\"\n\
             to = [\"192.0.2.2\"]\ndnssec = \"validate\"\n\n[[forward]]\nsuffix = \"b.lan\"\n\
             to = [\"192.0.2.3\"]\nrebind_protection = false\n"
        );
    }

    /// The comment lines above each block stay by place when the count grows, stays and shrinks,
    /// and those inside a block go. An empty list and `None` take every block out and keep the
    /// comments above the first. A file of CRLF gets CRLF.
    #[test]
    fn the_comments_above_each_block_stay_by_place() {
        let text = "# first\n[[forward]]\nsuffix = \"a.lan\"\n# inside\nto = [\"192.0.2.1\"]\n\n\
                    # second\n[[forward]]\nsuffix = \"b.lan\"\nto = [\"192.0.2.2\"]\n";
        let one = r#"[{ suffix = "c.lan", to = ["192.0.2.9"] }]"#;
        assert_eq!(
            write(text, Some(one)),
            "# first\n[[forward]]\nsuffix = \"c.lan\"\nto = [\"192.0.2.9\"]\n"
        );
        let two = r#"[{ suffix = "c.lan", to = ["192.0.2.9"] }, { suffix = "d.lan", to = ["192.0.2.8"] }]"#;
        assert_eq!(
            write(text, Some(two)),
            "# first\n[[forward]]\nsuffix = \"c.lan\"\nto = [\"192.0.2.9\"]\n\n\
             # second\n[[forward]]\nsuffix = \"d.lan\"\nto = [\"192.0.2.8\"]\n"
        );
        let three = r#"[{ suffix = "c.lan", to = ["192.0.2.9"] }, { suffix = "d.lan", to = ["192.0.2.8"] }, { suffix = "e.lan", to = ["192.0.2.7"] }]"#;
        assert_eq!(
            write(text, Some(three)),
            "# first\n[[forward]]\nsuffix = \"c.lan\"\nto = [\"192.0.2.9\"]\n\n\
             # second\n[[forward]]\nsuffix = \"d.lan\"\nto = [\"192.0.2.8\"]\n\n\
             [[forward]]\nsuffix = \"e.lan\"\nto = [\"192.0.2.7\"]\n"
        );
        for value in [Some("[]"), None] {
            assert_eq!(write(text, value), "# first\n", "{value:?}");
        }
        let crlf = text.replace('\n', "\r\n");
        assert_eq!(
            write(&crlf, Some(one)),
            "# first\r\n[[forward]]\r\nsuffix = \"c.lan\"\r\nto = [\"192.0.2.9\"]\r\n"
        );
    }

    /// A file with no block gets the blocks at its end, after a blank line. A list equal to the
    /// one of the file after the check keeps the bytes, also where the spelling differs.
    #[test]
    fn new_blocks_go_at_the_end_and_an_equal_list_keeps_the_file() {
        let one = r#"[{ suffix = "a.lan", to = ["10.0.0.1"] }]"#;
        assert_eq!(
            write("max_retries = 4", Some(one)),
            "max_retries = 4\n\n[[forward]]\nsuffix = \"a.lan\"\nto = [\"10.0.0.1\"]\n"
        );
        assert_eq!(
            write("", Some(one)),
            "[[forward]]\nsuffix = \"a.lan\"\nto = [\"10.0.0.1\"]\n"
        );
        assert_eq!(write("# only prose\n", Some("[]")), "# only prose\n");
        let text = "[[forward]] # mine\nto = [ '10.0.0.1' ] # why\nsuffix = 'a.lan'\n";
        let same = r#"[{ suffix = "a.lan", to = ["10.0.0.1:53"], dnssec = "validate", rebind_protection = true }]"#;
        assert_eq!(write(text, Some(same)), text);
        assert_ne!(
            write(text, Some(r#"[{ suffix = "a.lan", to = ["10.0.0.2"] }]"#)),
            text
        );
        let anchors = array_of(Path::new("server.toml"), "negative_trust_anchor").unwrap();
        let text =
            "[[negative_trust_anchor]]\nsuffix = \"x.test\"\nuntil = 2026-10-21T08:00:00+02:00\n";
        let same = r#"[{ suffix = "x.test", until = "2026-10-21T06:00:00Z", probe = true }]"#;
        let written = |value: &str| {
            let file = Path::new("/c/server.toml");
            replace_blocks(file, text, anchors, Some(value)).unwrap()
        };
        assert_eq!(written(same), text);
        assert_eq!(
            written(r#"[{ suffix = "x.test", until = "2026-10-21T07:00:00Z", probe = true }]"#),
            "[[negative_trust_anchor]]\nsuffix = \"x.test\"\nuntil = \"2026-10-21T07:00:00Z\"\n"
        );
    }

    /// The file as it ships gets the blocks at its end, below every commented setting, so a later
    /// `Set` that brings a commented setting to life puts it above the blocks rather than into the
    /// last of them. Taking the blocks out again gives the shipped text back.
    #[test]
    fn the_blocks_of_the_shipped_file_stay_below_its_settings() {
        let shipped = crate::defaults::ConfigFile::Server.default_text();
        let one = r#"[{ suffix = "a.lan", to = ["192.0.2.1"] }]"#;
        let written = write(shipped, Some(one));
        assert!(written.starts_with(shipped), "the shipped text moved");
        let file = Path::new("/c/server.toml");
        let set = super::super::set_in_text(file, &written, "max_retries", "5").unwrap();
        let raw: crate::raw::Server = toml::from_str(&set).expect(&set);
        let read = crate::Server::validate(raw, file).unwrap();
        assert_eq!(read.max_retries(), 5);
        assert_eq!(read.forwards().iter().count(), 1);
        // The round trip gives the shipped text back, byte for byte.
        assert_eq!(write(&written, None), shipped);
        assert_eq!(write(&written, Some("[]")), shipped);
    }

    /// A comment below the last block stays below the blocks: a new block past the old ones goes at
    /// the end of the file where no table follows, and after the last block where one does. A
    /// shorter list keeps the comment too. An empty list on an inline `forward = []` is no change.
    #[test]
    fn a_comment_below_the_last_block_stays_below() {
        let block =
            |suffix: &str| format!("[[forward]]\nsuffix = \"{suffix}\"\nto = [\"192.0.2.1\"]\n");
        let entry = |suffix: &str| format!("{{ suffix = \"{suffix}\", to = [\"192.0.2.1\"] }}");
        let one = format!("{}\n# trailing\n", block("a.lan"));
        let grown = write(
            &one,
            Some(&format!("[{}, {}]", entry("a.lan"), entry("b.lan"))),
        );
        assert_eq!(
            grown,
            format!("{}\n# trailing\n\n{}", block("a.lan"), block("b.lan"))
        );
        let two = format!("{}\n{}\n# trailing\n", block("a.lan"), block("b.lan"));
        let shrunk = write(&two, Some(&format!("[{}]", entry("a.lan"))));
        assert_eq!(shrunk, format!("{}\n# trailing\n", block("a.lan")));
        let zones = format!("{}\n# zones\n[zones]\nretry = 60\n", block("a.lan"));
        let grown = write(
            &zones,
            Some(&format!("[{}, {}]", entry("a.lan"), entry("b.lan"))),
        );
        assert_eq!(
            grown,
            format!(
                "{}\n{}\n# zones\n[zones]\nretry = 60\n",
                block("a.lan"),
                block("b.lan")
            )
        );
        let inline = "max_retries = 4\nforward = []\n";
        assert_eq!(write(inline, Some("[]")), inline);
        assert_eq!(write(inline, None), inline);
    }

    /// A value that is not a list of tables, a setting written as something other than blocks,
    /// and a block that holds a table of its own are each refused by the setting.
    #[test]
    fn what_cannot_be_written_as_blocks_is_refused() {
        let file = Path::new("/c/server.toml");
        for (text, value) in [
            ("", "3"),
            ("", "[1, 2]"),
            ("", "[{ suffix = \"a\" }]\nmax_retries = 4"),
            ("forward = [{ suffix = \"a\" }]\n", "[]"),
            ("[[forward]]\nsuffix = \"a\"\n[forward.x]\ny = 1\n", "[]"),
            ("[[forward]]\nx.y = 1\n", "[]"),
            ("", "[{ suffix = \"a\", nosuch = 1 }]"),
        ] {
            let error = replace_blocks(file, text, forward(), Some(value))
                .expect_err(&format!("{text:?} with {value}"));
            let error = error.to_string();
            assert!(error.contains("forward"), "{error}");
        }
    }

    /// The property of the block writer over many lists made from a seed: entries of one to three
    /// keys, with defaults and without, in any order of keys, over files with a comment above
    /// each block and a setting before them. What is written reads back as the list sent, with each
    /// default filled in, every other setting of the file stays, and the comment above the n-th
    /// block stays for each place both lists have.
    #[test]
    fn the_blocks_read_back_as_the_list_sent() {
        let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = move |below: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % below
        };
        for _ in 0..300 {
            let held = next(4) as usize;
            let mut text = String::from("max_retries = 4\n");
            for at in 0..held {
                text.push_str(&format!(
                    "\n# above {at}\n[[forward]]\nsuffix = \"old{at}.lan\"\n# in\n\
                     to = [\"192.0.2.1\"]\n"
                ));
            }
            let sent = next(4) as usize;
            let mut entries = Vec::new();
            let mut wanted = Vec::new();
            for at in 0..sent {
                let mut keys = vec![
                    format!("suffix = \"new{at}.lan\""),
                    format!("to = [\"192.0.2.{}\"]", next(250) + 1),
                ];
                let dnssec = ["validate", "insecure"][next(2) as usize];
                if dnssec == "insecure" || next(2) == 0 {
                    keys.push(format!("dnssec = \"{dnssec}\""));
                }
                let rebind = next(2) == 0;
                if !rebind || next(2) == 0 {
                    keys.push(format!("rebind_protection = {rebind}"));
                }
                let turn = next(keys.len() as u64) as usize;
                keys.rotate_left(turn);
                entries.push(format!("{{ {} }}", keys.join(", ")));
                wanted.push((format!("new{at}.lan"), dnssec, rebind));
            }
            let value = format!("[{}]", entries.join(", "));
            let written = write(&text, Some(&value));
            let raw: crate::raw::Server = toml::from_str(&written).expect(&written);
            assert_eq!(raw.max_retries, Some(4), "{written}");
            let read = crate::Server::validate(raw, Path::new("/c/server.toml")).unwrap();
            let got: Vec<(String, &str, bool)> = read
                .forwards()
                .iter()
                .map(|f| {
                    (
                        f.suffix().to_string(),
                        f.dnssec().as_str(),
                        f.rebind_protection(),
                    )
                })
                .collect();
            let wanted: Vec<(String, &str, bool)> = wanted
                .iter()
                .map(|(suffix, dnssec, rebind)| (format!("{suffix}."), *dnssec, *rebind))
                .collect();
            assert_eq!(got, wanted, "{value}\n{written}");
            for at in 0..held {
                assert_eq!(
                    written.contains(&format!("# above {at}\n")),
                    at < sent.max(1),
                    "{value}\n{written}"
                );
            }
            assert!(!written.contains("# in\n"), "{written}");
        }
    }
}
