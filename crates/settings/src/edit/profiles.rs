//! `[member]` and the `[[group]]` profiles of the `zone.toml` of a secondary catalog zone, each
//! replaced whole with the transfer rules under it.
//!
//! A `Set` of `member` carries one inline table, and a `Set` of `group` a list of them, each with
//! its rules as `transfer = { allow = [...] }`. The writer gives each table its own block, with
//! its rules right after it as `[[member.transfer.allow]]` or `[[group.transfer.allow]]` blocks,
//! so TOML reads each rule under its own table. A `transfer` with no rule is written as the header
//! `[member.transfer]` or `[group.transfer]` alone, which closes the transfers of the member, and a
//! table with no `transfer` writes none, so the member takes the rules of a later place.
//!
//! The n-th `[[group]]` block is written where the n-th block of the file stood, so the comment
//! lines above it stay, and the lines inside it go. The writer refuses a layout that it cannot
//! replace whole, and leaves the file as it is: another header between a table and its rules, a
//! `transfer` written inline or as dotted keys, and any other table inside a block. Such a file is
//! a hand edit, and the operator sends the whole file. After a write, the new text reads back as
//! the tables sent, and every other value of the file reads as it did. A list that checks to the
//! one of the file keeps the file byte for byte, and an `Unset` takes the table out where the file
//! holds one, an empty one too. `take` is a key of a profile alone: `[member]` refuses it.

use std::ops::Range;
use std::path::Path;

use crate::error::ConfigError;

/// The table of `zone.toml` that a `Set` or an `Unset` replaces whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Which {
    /// `[member]`, one table.
    Member,
    /// `[[group]]`, a list of tables.
    Group,
}

impl Which {
    fn name(self) -> &'static str {
        match self {
            Self::Member => "member",
            Self::Group => "group",
        }
    }
}

/// The keys of a profile and of `[member]` other than `transfer`, in the order that the writer
/// writes them: those of `raw::MemberSettings`.
const KEYS: &[&str] = &[
    "name",
    "take",
    "primaries",
    "primary_pins",
    "primary_client_certificate",
    "query_from",
    "notify",
    "notify_key",
    "notify_from",
    "primary_key",
    "min_refresh",
    "max_refresh",
    "min_retry",
    "max_retry",
    "enabled",
    "zonemd",
    "dnssec",
    "rebind_protection",
    "update",
    "default_ttl",
    "ns_ttl",
    "record_expiry",
    "serial",
];

/// The settings of a table that a change cannot drop with no sign: a key that the table of the
/// file holds, a `transfer` of the file with a rule of `key`, or a `primaries` of the file with an
/// encrypted entry, is refused where the sent table leaves it out and does not name it in
/// [`TAKEN_OUT`].
pub const PROTECTED: &[&str] = &[
    "primary_key",
    "notify_key",
    "transfer",
    "primaries",
    "primary_pins",
    "primary_client_certificate",
];

/// The member of a sent table that names the settings of [`PROTECTED`] that the change takes out:
/// the `null` members of a `PATCH` body, which the API writes here. No file holds it, since
/// `raw::MemberSettings` refuses it, and the writer takes it out before it writes.
pub const TAKEN_OUT: &str = "taken_out";

/// The keys of one transfer rule, in the order of `raw::TransferAllow`. A profile refuses
/// `encrypted` and `client_certificate` in this build, so they are written for the check of the
/// file to refuse at their place, as `key` is.
const RULE_KEYS: &[&str] = &["from", "key", "encrypted", "client_certificate"];

/// The table that `setting` names in the file at `path`, where it is `member` or `group` of
/// `zone.toml`, read as a TOML key path.
pub(super) fn named(path: &Path, setting: &str) -> Option<Which> {
    if path.file_name().and_then(std::ffi::OsStr::to_str) != Some(crate::zones::META) {
        return None;
    }
    let keys = toml_edit::Key::parse(setting).ok()?;
    match keys.iter().map(toml_edit::Key::get).collect::<Vec<_>>()[..] {
        ["member"] => Some(Which::Member),
        ["group"] => Some(Which::Group),
        _ => None,
    }
}

/// The text of the file `file` with `which` replaced by `value`, TOML text, or taken out where
/// `value` is `None`.
pub(super) fn replace(
    file: &Path,
    text: &str,
    which: Which,
    value: Option<&str>,
) -> Result<String, ConfigError> {
    let mut entries = entries_of(file, which, value)?;
    let taken_out = taken_out_of(file, which, &mut entries)?;
    if value.is_some() {
        no_silent_drop(file, text, which, &entries, &taken_out)?;
    }
    let changed = written(file, text, which, value.map(|_| entries.as_slice()))?;
    // A table sent that checks to the one of the file, as a read sent back gives it, keeps the
    // file. An `Unset` takes the table out where the file holds one, also an empty one that
    // checks the same as none.
    if value.is_some() && kept(file, text, &changed) {
        return Ok(text.to_string());
    }
    read_back(
        file,
        text,
        &changed,
        which,
        value.map(|_| entries.as_slice()),
    )?;
    Ok(changed)
}

/// The refusal of `value` at `place`.
fn refused(file: &Path, place: &str, why: String) -> ConfigError {
    ConfigError::invalid(file, place, why)
}

/// The refusal of a layout of the file that the writer does not replace.
fn hand_edit(file: &Path, which: Which) -> ConfigError {
    let name = which.name();
    refused(
        file,
        name,
        format!(
            "is written in this file by hand in a layout that the writer does not replace: \
             another table between a [{name}] table and its rules, its transfer written inline \
             or as dotted keys, or another table inside it. Send the whole file"
        ),
    )
}

/// The entries of `value`: one table for `member`, the list for `group`, each checked for its
/// keys and the shape of its `transfer`. None for an `Unset`.
fn entries_of(
    file: &Path,
    which: Which,
    value: Option<&str>,
) -> Result<Vec<toml_edit::InlineTable>, ConfigError> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let name = which.name();
    // The value carries the rules of transfers of the members, so the words repeat no part of it.
    let shape = || {
        refused(
            file,
            name,
            String::from(match which {
                Which::Member => "takes one table, and the value sent is not one",
                Which::Group => "takes a list of tables, and the value sent is not one",
            }),
        )
    };
    let parsed = crate::toml_text::editable(&format!("value = {value}")).map_err(|_| shape())?;
    let item = parsed.get("value").ok_or_else(shape)?;
    let entries: Vec<toml_edit::InlineTable> = match which {
        Which::Member => vec![item.as_inline_table().cloned().ok_or_else(shape)?],
        Which::Group => item
            .as_array()
            .ok_or_else(shape)?
            .iter()
            .map(|entry| entry.as_inline_table().cloned())
            .collect::<Option<_>>()
            .ok_or_else(shape)?,
    };
    for (at, entry) in entries.iter().enumerate() {
        let place = match which {
            Which::Member => String::from("member"),
            Which::Group => format!("group[{at}]"),
        };
        for (key, value) in entry.iter() {
            if key == "transfer" {
                check_transfer(file, &format!("{place}.transfer"), value)?;
                continue;
            }
            // The names that the change takes out, which `taken_out_of` reads.
            if key == TAKEN_OUT {
                continue;
            }
            // `take` says whether a profile makes the members of its group. `[member]` holds the
            // settings of every member, so it takes no `take`, not even the default: a write that
            // left `take = true` out would replace the table with one that the operator did not
            // send.
            if which == Which::Member && key == "take" {
                return Err(refused(
                    file,
                    "member.take",
                    String::from(
                        "is a key of a [[group]] profile alone, and [member] holds the settings \
                         of every member. Leave the key out",
                    ),
                ));
            }
            if !KEYS.contains(&key) {
                return Err(refused(
                    file,
                    &place,
                    format!(
                        "holds the key {key:?}, which is not a key of a [{name}] table. It takes \
                         {} and transfer",
                        KEYS.join(", ")
                    ),
                ));
            }
        }
    }
    Ok(entries)
}

/// The place of the entry `at` of `which` in a sent body: `member`, or `group[at]`.
fn place_of_entry(which: Which, at: usize) -> String {
    match which {
        Which::Member => String::from("member"),
        Which::Group => format!("group[{at}]"),
    }
}

/// The names of [`TAKEN_OUT`] of each entry, which this takes out of the entry. Each is a list of
/// distinct names of [`PROTECTED`], none of which the entry also sends with a value. An entry with
/// no such member takes out nothing.
fn taken_out_of(
    file: &Path,
    which: Which,
    entries: &mut [toml_edit::InlineTable],
) -> Result<Vec<Vec<String>>, ConfigError> {
    let mut out = Vec::with_capacity(entries.len());
    for (at, entry) in entries.iter_mut().enumerate() {
        let place = format!("{}.{TAKEN_OUT}", place_of_entry(which, at));
        let Some(value) = entry.remove(TAKEN_OUT) else {
            out.push(Vec::new());
            continue;
        };
        let shape = || {
            refused(
                file,
                &place,
                format!(
                    "takes a list of the settings that the change takes out, each once, of {}",
                    PROTECTED.join(", ")
                ),
            )
        };
        let mut names: Vec<String> = Vec::new();
        for item in value.as_array().ok_or_else(shape)?.iter() {
            let name = item.as_str().ok_or_else(shape)?;
            if !PROTECTED.contains(&name) || names.iter().any(|seen| seen == name) {
                return Err(shape());
            }
            if entry.contains_key(name) {
                return Err(refused(
                    file,
                    &place,
                    format!("names {name}, which the same table sends with a value"),
                ));
            }
            names.push(name.to_owned());
        }
        out.push(names);
    }
    Ok(out)
}

/// The settings of [`PROTECTED`] that `table`, a table of the file, holds: each key, a `transfer`
/// that holds a rule of `key`, and a `primaries` with an encrypted entry.
fn protected_in(table: &toml::Table) -> Vec<&'static str> {
    PROTECTED
        .iter()
        .copied()
        .filter(|setting| match *setting {
            "transfer" => table
                .get("transfer")
                .and_then(|transfer| transfer.get("allow"))
                .and_then(toml::Value::as_array)
                .is_some_and(|rules| rules.iter().any(|rule| rule.get("key").is_some())),
            "primaries" => encrypted_list(table.get("primaries")),
            key => table.contains_key(key),
        })
        .collect()
}

/// Whether `value`, a `primaries` of a table, holds an entry over TLS or QUIC.
fn encrypted_list(value: Option<&toml::Value>) -> bool {
    value.and_then(toml::Value::as_array).is_some_and(|list| {
        list.iter()
            .filter_map(toml::Value::as_str)
            .any(encrypted_entry)
    })
}

/// Whether `text`, one entry of `primaries`, is over TLS or QUIC.
fn encrypted_entry(text: &str) -> bool {
    matches!(text.split_once("://"), Some(("tls" | "quic", _)))
}

/// Whether `value`, a `primaries` that a change sends, holds entries and none over TLS or QUIC.
fn plain_sent(value: Option<&toml_edit::Value>) -> bool {
    value
        .and_then(toml_edit::Value::as_array)
        .is_some_and(|list| {
            !list.is_empty()
                && list
                    .iter()
                    .filter_map(toml_edit::Value::as_str)
                    .all(|text| !encrypted_entry(text))
        })
}

/// Refuse a change that leaves out a setting of [`PROTECTED`] that the table of `text`, the file
/// as the base holds it, holds today, where the sent table does not name it in [`TAKEN_OUT`]. A
/// profile is the profile of the file of the same `name`, octet by octet, wherever it stands in
/// the list. A profile that the list leaves out goes, and so does a sent `transfer` in place of
/// the one of the file: the client named both.
fn no_silent_drop(
    file: &Path,
    text: &str,
    which: Which,
    entries: &[toml_edit::InlineTable],
    taken_out: &[Vec<String>],
) -> Result<(), ConfigError> {
    // The base checked as a file of the set, so a text that does not read holds no table to keep.
    let Ok(document) = toml::from_str::<toml::Table>(text) else {
        return Ok(());
    };
    let empty = Vec::new();
    for (at, entry) in entries.iter().enumerate() {
        let old = match which {
            Which::Member => document.get("member").and_then(toml::Value::as_table),
            Which::Group => {
                let Some(name) = entry.get("name").and_then(toml_edit::Value::as_str) else {
                    continue;
                };
                document
                    .get("group")
                    .and_then(toml::Value::as_array)
                    .and_then(|profiles| {
                        profiles.iter().find_map(|profile| {
                            let profile = profile.as_table()?;
                            (profile.get("name")?.as_str()? == name).then_some(profile)
                        })
                    })
            }
        };
        let Some(old) = old else {
            continue;
        };
        let named = taken_out.get(at).unwrap_or(&empty);
        // A plain list in place of an encrypted one moves the members of the table to plain DNS,
        // so the change names the two keys of the encrypted list as taken out beside it.
        let keys = ["primary_pins", "primary_client_certificate"];
        if encrypted_list(old.get("primaries"))
            && plain_sent(entry.get("primaries"))
            && !keys.iter().all(|key| named.iter().any(|name| name == key))
        {
            return Err(refused(
                file,
                &format!("{}.primaries", place_of_entry(which, at)),
                String::from(
                    "holds encrypted primaries in the file, and this change sends plain ones. \
                     Send primary_pins and primary_client_certificate as null beside them to move \
                     the table to plain DNS",
                ),
            ));
        }
        for setting in protected_in(old) {
            if entry.contains_key(setting) || named.iter().any(|name| name == setting) {
                continue;
            }
            let table = match (which, entry.get("name").and_then(toml_edit::Value::as_str)) {
                (Which::Group, Some(name)) => format!("profile {name:?}"),
                _ => String::from("[member]"),
            };
            return Err(refused(
                file,
                &format!("{}.{setting}", place_of_entry(which, at)),
                format!(
                    "{table} holds {setting} in the file, and this change leaves it out. Send it \
                     with its value to keep it, or send it as null to take it out"
                ),
            ));
        }
    }
    Ok(())
}

/// The tables of a `Set` of `setting` of the file at `path` to `value`, without [`TAKEN_OUT`], and
/// the words of the settings that it takes out, such as "take out member.primary_key in
/// zones/x/zone.toml". `None` where it is no `Set` of `member` or `group` of `zone.toml`, or takes
/// nothing out.
fn taken_out_of_set(
    path: &Path,
    setting: &str,
    value: &str,
) -> Option<(Which, Vec<toml_edit::InlineTable>, String)> {
    let which = named(path, setting)?;
    let mut entries = entries_of(path, which, Some(value)).ok()?;
    let taken = taken_out_of(path, which, &mut entries).ok()?;
    if taken.iter().all(Vec::is_empty) {
        return None;
    }
    let places: Vec<String> = taken
        .iter()
        .enumerate()
        .flat_map(|(at, names)| {
            names
                .iter()
                .map(move |name| format!("{}.{name}", place_of_entry(which, at)))
        })
        .collect();
    let words = format!("take out {} in {}", places.join(", "), path.display());
    Some((which, entries, words))
}

/// The words of the settings that a `Set` takes out, as [`taken_out_summary`] starts with them, for
/// a batch that names the `Set` with no words of its own. `None` where it takes nothing out.
pub fn taken_out_places(path: &Path, setting: &str, value: &str) -> Option<String> {
    taken_out_of_set(path, setting, value).map(|(_, _, words)| words)
}

/// The words of the audit row of a `Set` of `setting` of the file at `path` to `value`, where it
/// is `member` or `group` of `zone.toml` and a table names settings in [`TAKEN_OUT`]: each setting
/// that the change takes out first, so a cut of a long row keeps them, then the value without
/// [`TAKEN_OUT`]. `None` for any other `Set`, whose words are those of its value.
pub fn taken_out_summary(path: &Path, setting: &str, value: &str) -> Option<String> {
    let (which, entries, words) = taken_out_of_set(path, setting, value)?;
    let shown = match which {
        Which::Member => entries.first()?.to_string(),
        Which::Group => {
            let mut list = toml_edit::Array::new();
            for entry in entries {
                list.push(toml_edit::Value::InlineTable(entry));
            }
            list.to_string()
        }
    };
    Some(format!("{words}, and set {setting} to {}", shown.trim()))
}

/// Refuse a `transfer` that is not one table that holds at most `allow`, a list of rules, each
/// with the keys of a rule alone.
fn check_transfer(file: &Path, place: &str, value: &toml_edit::Value) -> Result<(), ConfigError> {
    let shape = || {
        refused(
            file,
            place,
            String::from(
                "takes one table that holds allow, a list of rules, each with from, key or both",
            ),
        )
    };
    let table = value.as_inline_table().ok_or_else(shape)?;
    for (key, value) in table.iter() {
        if key != "allow" {
            return Err(shape());
        }
        for rule in value.as_array().ok_or_else(shape)?.iter() {
            let rule = rule.as_inline_table().ok_or_else(shape)?;
            if rule.iter().any(|(key, _)| !RULE_KEYS.contains(&key)) {
                return Err(shape());
            }
        }
    }
    Ok(())
}

/// Where one table of `which` stands in the text: from the comment lines above its header to the
/// end of the line of its last value or of its last rule, and the start of its header.
struct Place {
    above: usize,
    start: usize,
    end: usize,
}

/// The start of the line of the header `span`, where only blanks stand before it on its line.
fn line_start(text: &str, span: &Range<usize>) -> Option<usize> {
    let mut start = text.get(..span.start)?.rfind('\n').map_or(0, |at| at + 1);
    if start == 0 && text.starts_with('\u{feff}') {
        start = '\u{feff}'.len_utf8();
    }
    text.get(start..span.start)?
        .chars()
        .all(|c| c == ' ' || c == '\t')
        .then_some(start)
}

/// The end of the line where `at` stands, its line end included, where only a comment follows.
fn line_end(text: &str, at: usize) -> Option<usize> {
    let end = text
        .get(at..)?
        .find('\n')
        .map_or(text.len(), |found| at + found + 1);
    let rest = text.get(at..end)?.trim();
    (rest.is_empty() || rest.starts_with('#')).then_some(end)
}

/// The end of the last value of `table`, which holds values alone, or `None` where it holds
/// something else.
fn values_end(table: &toml_edit::Table, from: usize) -> Option<usize> {
    let mut last = from;
    for (_, item) in table.iter() {
        last = last.max(item.as_value()?.span()?.end);
    }
    Some(last)
}

/// The place of `table`, a table of `which` with its own header, and the starts of every header
/// that it holds: its own, that of its `transfer` and those of its rules. `None` where its layout
/// is one that the writer does not replace.
fn place_of(text: &str, table: &toml_edit::Table) -> Option<(Place, Vec<usize>)> {
    if table.is_implicit() || table.is_dotted() {
        return None;
    }
    let header = table.span()?;
    let start = line_start(text, &header)?;
    let mut headers = vec![header.start];
    let mut last = header.end;
    for (key, item) in table.iter() {
        match item {
            toml_edit::Item::Value(value) if key != "transfer" => {
                last = last.max(value.span()?.end);
            }
            toml_edit::Item::Table(transfer) if key == "transfer" && !transfer.is_dotted() => {
                if !transfer.is_implicit() {
                    let span = transfer.span()?;
                    line_start(text, &span)?;
                    headers.push(span.start);
                    last = last.max(span.end);
                }
                for (key, item) in transfer.iter() {
                    match item {
                        toml_edit::Item::Value(value) if !transfer.is_implicit() => {
                            last = last.max(value.span()?.end);
                        }
                        toml_edit::Item::ArrayOfTables(rules) if key == "allow" => {
                            for rule in rules.iter() {
                                let span = rule.span()?;
                                line_start(text, &span)?;
                                headers.push(span.start);
                                last = last.max(values_end(rule, span.end)?);
                            }
                        }
                        _ => return None,
                    }
                }
            }
            _ => return None,
        }
    }
    let end = line_end(text, last)?;
    let above = table
        .decor()
        .prefix()
        .and_then(toml_edit::RawString::span)
        .map_or(start, |prefix| prefix.start.min(start));
    Some((Place { above, start, end }, headers))
}

/// The start of the header of every table and every block of the document under `table`, each as
/// it stands in the text.
fn all_headers(table: &toml_edit::Table, into: &mut Vec<usize>) {
    for (_, item) in table.iter() {
        match item {
            toml_edit::Item::Table(inner) => {
                // An implicit table and a dotted one have no header of their own: their span is
                // that of a key.
                if let Some(span) = inner
                    .span()
                    .filter(|_| !inner.is_implicit() && !inner.is_dotted())
                {
                    into.push(span.start);
                }
                all_headers(inner, into);
            }
            toml_edit::Item::ArrayOfTables(blocks) => {
                for block in blocks.iter() {
                    if let Some(span) = block.span() {
                        into.push(span.start);
                    }
                    all_headers(block, into);
                }
            }
            _ => {}
        }
    }
}

/// The places of the tables of `which` in `text`, in their order, each of which holds its own
/// headers and no other header. `Err` where a layout is one that the writer does not replace.
fn places(file: &Path, text: &str, which: Which) -> Result<Vec<Place>, ConfigError> {
    let document = crate::toml_text::spanned(text.to_string())
        .map_err(|error| ConfigError::invalid(file, "content", error.to_string()))?;
    let tables: Vec<&toml_edit::Table> = match (which, document.as_table().get(which.name())) {
        (_, None) => return Ok(Vec::new()),
        (Which::Member, Some(toml_edit::Item::Table(table))) => vec![table],
        (Which::Group, Some(toml_edit::Item::ArrayOfTables(blocks))) => blocks.iter().collect(),
        _ => return Err(hand_edit(file, which)),
    };
    let mut every = Vec::new();
    all_headers(document.as_table(), &mut every);
    let mut out = Vec::with_capacity(tables.len());
    for table in tables {
        let (place, own) = place_of(text, table).ok_or_else(|| hand_edit(file, which))?;
        // No header of another table stands inside the span of this one: TOML reads a rule after
        // such a header under its own table all the same, and a span over it would take it out.
        if every
            .iter()
            .any(|at| (place.start..place.end).contains(at) && !own.contains(at))
        {
            return Err(hand_edit(file, which));
        }
        out.push(place);
    }
    Ok(out)
}

/// The block of one entry of `which`, with its rules after it, each line with `end`.
fn block_of(which: Which, entry: &toml_edit::InlineTable, end: &str) -> String {
    let name = which.name();
    let mut block = match which {
        Which::Member => format!("[{name}]{end}"),
        Which::Group => format!("[[{name}]]{end}"),
    };
    let line = |block: &mut String, key: &str, value: &toml_edit::Value| {
        let mut value = value.clone();
        value.decor_mut().clear();
        block.push_str(&format!(
            "{} = {value}{end}",
            toml_edit::Key::new(key).display_repr()
        ));
    };
    for key in KEYS {
        // `take = true` is the default of a profile, which a read gives on each, so the writer
        // leaves it out, as a file of the operator does. `[member]` never gets here with `take`.
        if which == Which::Group
            && *key == "take"
            && entry.get(key).and_then(toml_edit::Value::as_bool) == Some(true)
        {
            continue;
        }
        if let Some(value) = entry.get(key) {
            line(&mut block, key, value);
        }
    }
    let Some(transfer) = entry
        .get("transfer")
        .and_then(toml_edit::Value::as_inline_table)
    else {
        return block;
    };
    let rules: Vec<&toml_edit::InlineTable> = transfer
        .get("allow")
        .and_then(toml_edit::Value::as_array)
        .map(|rules| {
            rules
                .iter()
                .filter_map(toml_edit::Value::as_inline_table)
                .collect()
        })
        .unwrap_or_default();
    if rules.is_empty() {
        block.push_str(&format!("[{name}.transfer]{end}"));
    }
    for rule in rules {
        block.push_str(&format!("[[{name}.transfer.allow]]{end}"));
        for key in RULE_KEYS {
            if let Some(value) = rule.get(key) {
                line(&mut block, key, value);
            }
        }
    }
    block
}

/// The text with the tables of `which` written from `entries`, or taken out where `entries` is
/// `None`, before any check of what it reads as.
fn written(
    file: &Path,
    text: &str,
    which: Which,
    entries: Option<&[toml_edit::InlineTable]>,
) -> Result<String, ConfigError> {
    let places = places(file, text, which)?;
    // The table of the other name must keep its rules too: one that stands across the other is a
    // hand edit, whichever of the two a change replaces.
    let other = match which {
        Which::Member => Which::Group,
        Which::Group => Which::Member,
    };
    self::places(file, text, other).map_err(|_| hand_edit(file, which))?;
    let end = crate::edit::line_end_of(&crate::edit::lines_of(text));
    let blocks: Vec<String> = entries
        .unwrap_or_default()
        .iter()
        .map(|entry| block_of(which, entry, end))
        .collect();
    let mut changed = String::with_capacity(text.len());
    let mut at = 0;
    for (index, place) in places.iter().enumerate() {
        match blocks.get(index) {
            Some(block) => {
                changed.push_str(&text[at..place.start]);
                changed.push_str(block);
            }
            // The first table that goes keeps the comment lines above it, and drops the blank
            // lines right above it, as `blocks` does.
            None if index == 0 => {
                let kept = &text[at..place.start];
                changed.push_str(&kept[..before_blank_lines(kept)]);
            }
            None => changed.push_str(&text[at..place.above.max(at)]),
        }
        at = place.end;
    }
    let tail = &text[at..];
    let extra = blocks.iter().skip(places.len());
    match places.last() {
        // New blocks past the old ones go right after the last of them, so its rules and its
        // comments stay apart from the tables after it.
        Some(_) => {
            for block in extra {
                changed.push_str(end);
                changed.push_str(block);
            }
            changed.push_str(tail);
        }
        None => {
            changed.push_str(tail);
            for block in extra {
                if !changed.trim_start_matches('\u{feff}').is_empty() {
                    if !changed.ends_with('\n') {
                        changed.push_str(end);
                    }
                    changed.push_str(end);
                }
                changed.push_str(block);
            }
        }
    }
    Ok(changed)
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

/// Whether the text `changed` checks to the same secondary catalog zone as `text`, its profiles
/// and its `[member]` included, with every other value as it was: then the file stays byte for
/// byte. A text that does not check is never kept: the check of the revision refuses it.
fn kept(file: &Path, text: &str, changed: &str) -> bool {
    let checked =
        |text: &str| -> Option<(Vec<crate::zones::Profile>, crate::zones::MemberSettings)> {
            let raw: crate::raw::Zone = toml::from_str(text).ok()?;
            match crate::zones::validate_meta(&raw, file).ok()?.kind() {
                crate::zones::ZoneKind::SecondaryCatalog(catalog) => {
                    Some((catalog.groups().to_vec(), catalog.member().clone()))
                }
                _ => None,
            }
        };
    let rest = |text: &str| -> Option<toml::Table> {
        let mut table = toml::from_str::<toml::Table>(text).ok()?;
        table.remove("member");
        table.remove("group");
        Some(table)
    };
    match (checked(text), checked(changed), rest(text), rest(changed)) {
        (Some(old), Some(new), Some(before), Some(after)) => old == new && before == after,
        _ => false,
    }
}

/// The value that the entries read as: each table with a `transfer` that holds no rule read as
/// the empty table that its header gives, and `take = true` of a profile, which the writer leaves
/// out, left out.
fn wanted(which: Which, entries: Option<&[toml_edit::InlineTable]>) -> Option<toml::Value> {
    let entries = entries?;
    let tables: Vec<toml::Value> = entries
        .iter()
        .filter_map(|entry| {
            let mut read: toml::Table = toml::from_str(&format!("value = {entry}")).ok()?;
            let toml::Value::Table(mut table) = read.remove("value")? else {
                return None;
            };
            if which == Which::Group && table.get("take") == Some(&toml::Value::Boolean(true)) {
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
            Some(toml::Value::Table(table))
        })
        .collect();
    match which {
        Which::Member => tables.into_iter().next(),
        Which::Group => (!tables.is_empty()).then_some(toml::Value::Array(tables)),
    }
}

/// Refuse `changed` where it does not read as `text` with `which` holding `entries`: the tables
/// sent, each with its rules under it, and every other value of the file as it was, the table of
/// the other name included.
fn read_back(
    file: &Path,
    text: &str,
    changed: &str,
    which: Which,
    entries: Option<&[toml_edit::InlineTable]>,
) -> Result<(), ConfigError> {
    let fault = || {
        refused(
            file,
            which.name(),
            String::from("could not be written as tables, and the file is left as it is"),
        )
    };
    let read = |text: &str| toml::from_str::<toml::Table>(text).ok();
    let (Some(mut before), Some(mut after)) = (read(text), read(changed)) else {
        return Err(fault());
    };
    before.remove(which.name());
    let written = after.remove(which.name());
    if written != wanted(which, entries) || before != after {
        return Err(fault());
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "profiles/key_tests.rs"]
mod key_tests;
