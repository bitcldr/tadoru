//! `config.json`: the settings of the saved revision, and the check of each file of the config root.

use config::known_files::{self, KnownFile, KnownFiles, Unread};
use config::{Generations, Roots};
use serde::Serialize;
use serde_json::Value;
use settings::shareable::{FileKind, Judged, StandIns, shared_check, shared_settings};
use settings::zones::{Part, Placement, placement_of};
use tadoru_core::Revision;

use super::Missing;

/// The most bytes of the entries of each list of the file, as they are written.
const SETTINGS_BYTES: usize = 384 * 1024;
const CHECKS_BYTES: usize = 128 * 1024;

/// The names of the two sources in the manifest.
const SAVED: &str = "saved revision";
const CONFIG_ROOT: &str = "config root";

#[derive(Debug, Serialize)]
pub(super) struct Configuration {
    settings: Option<Settings>,
    config_root: Option<ConfigRoot>,
}

#[derive(Debug, Serialize)]
struct Settings {
    /// `saved_revision`, or `config_root` where there is no saved revision or it does not read.
    from: &'static str,
    revision: Option<u64>,
    files: Vec<Value>,
}

#[derive(Debug, Serialize)]
struct ConfigRoot {
    files: Vec<Value>,
    /// The files and folders at the top that are no configuration. The command did not open them.
    not_opened: usize,
    /// How many files of the saved revision the config root lacks, where both read whole.
    only_in_saved: Option<usize>,
}

impl Configuration {
    /// The saved revision that `settings` holds.
    pub(super) fn revision(&self) -> Option<u64> {
        self.settings.as_ref()?.revision
    }
}

/// The saved revision, or why there is none, in a word of the manifest.
type Saved = Result<Revision, &'static str>;

/// Read both, and add to `missing` what is not here.
pub(super) fn read(
    roots: &Roots,
    stand_ins: &mut StandIns,
    missing: &mut Vec<Missing>,
) -> Configuration {
    let generations = Generations::new(&roots.state.path);
    let saved = || match generations.current_for_report() {
        Ok(Some(revision)) => Ok(revision),
        Ok(None) => Err("no_revision"),
        Err(_) => Err("unreadable"),
    };
    read_with(roots, saved, stand_ins, missing)
}

/// [`read`] with `current` as the reader of the pointer, so a test can move it.
pub(super) fn read_with(
    roots: &Roots,
    mut current: impl FnMut() -> Saved,
    stand_ins: &mut StandIns,
    missing: &mut Vec<Missing>,
) -> Configuration {
    let first = current();
    let mut both = |at: Saved| {
        let directory = |at| Generations::new(&roots.state.path).directory(at);
        let saved = at.and_then(|at| {
            let files = known_files::read(&directory(at)).map_err(|_| "unreadable")?;
            Ok((at.value(), files))
        });
        (saved, known_files::read(&roots.config.path), current())
    };
    // A change between the two reads mixes the files of two revisions, so they are read once more.
    let (mut saved, mut on_disk, then) = both(first);
    if then != first {
        // The first two go before the next two come, because each can be large.
        drop((saved, on_disk));
        let last;
        (saved, on_disk, last) = both(then);
        if last != then {
            missing.push(Missing::new(SAVED, "changed"));
        }
    }

    let saved = saved
        .inspect_err(|why| missing.push(Missing::new(SAVED, why)))
        .ok();
    let on_disk = on_disk
        .inspect_err(|_| missing.push(Missing::new(CONFIG_ROOT, "unreadable")))
        .ok();
    for (part, files) in [
        (SAVED, saved.as_ref().map(|(_, files)| files)),
        (CONFIG_ROOT, on_disk.as_ref()),
    ] {
        if files.is_some_and(|files| files.cut) {
            missing.push(Missing::new(part, "too_many_names"));
        }
    }

    // A start takes the files of the config root as a change, and the saved revision as it is.
    let source = match (&saved, &on_disk) {
        (Some((revision, files)), _) => {
            // An entry that `settings` holds says itself how it read.
            let hidden = files
                .files
                .iter()
                .filter(|file| file.bytes.is_err() && !has_settings(&file.path));
            let hidden = hidden.count();
            if hidden > 0 {
                missing.push(Missing {
                    left_out: Some(hidden),
                    ..Missing::new(SAVED, "unreadable")
                });
            }
            Some(("saved_revision", Some(*revision), files, Judged::Running))
        }
        (None, Some(files)) => Some(("config_root", None, files, Judged::Change)),
        (None, None) => None,
    };
    let settings = source.map(|(from, revision, files, judged)| {
        let shown = settings_of(roots, files, judged, stand_ins);
        Settings {
            from,
            revision,
            files: fitted("settings", shown, SETTINGS_BYTES, 0, missing).0,
        }
    });
    let config_root = on_disk.map(|files| {
        let saved = saved.as_ref().map(|(_, files)| files);
        let shown = checks_of(roots, &files, saved, stand_ins);
        ConfigRoot {
            files: fitted(CONFIG_ROOT, shown, CHECKS_BYTES, 0, missing).0,
            not_opened: files.others,
            only_in_saved: saved.and_then(|saved| only_in(saved, &files)),
        }
    });
    Configuration {
        settings,
        config_root,
    }
}

/// Whether [`settings_of`] has an entry for the file at `path`: one of the top or the `zone.toml` of
/// a zone.
fn has_settings(path: &str) -> bool {
    matches!(
        placement_of(path.as_ref()),
        Ok(Placement::Elsewhere | Placement::Part(_, Part::Meta))
    )
}

fn named<'f>(files: &'f KnownFiles, path: &str) -> Option<&'f KnownFile> {
    // The files are in the order of their paths, and there can be thousands.
    let at = files
        .files
        .binary_search_by(|file| file.path.as_str().cmp(path));
    at.ok().map(|at| &files.files[at])
}

/// Whether `files` holds a file at `path`, or `None` where that is not known: the file went during
/// the read, the walk was cut before it, or a folder above did not read.
fn holds(files: &KnownFiles, path: &str) -> Option<bool> {
    if let Some(file) = named(files, path) {
        return (file.bytes != Err(Unread::Gone)).then_some(true);
    }
    let mut above = std::path::Path::new(path).ancestors().skip(1);
    let unseen = files.cut
        || above.any(|folder| {
            folder
                .to_str()
                .and_then(|folder| named(files, folder))
                .is_some()
        });
    (!unseen).then_some(false)
}

/// How many files of `saved` the config root `files` lacks, where both were seen whole and each file
/// was still there at its read.
pub(super) fn only_in(saved: &KnownFiles, files: &KnownFiles) -> Option<usize> {
    // An entry at a place where no file belongs is a folder that did not read, or a stray name.
    let known = |file: &KnownFile| placement_of(file.path.as_ref()).is_ok();
    let whole = !saved.cut && !files.cut && saved.files.iter().all(known);
    let mut lacks = 0;
    for file in &saved.files {
        holds(saved, &file.path)?;
        lacks += usize::from(!holds(files, &file.path)?);
    }
    whole.then_some(lacks)
}

/// Whether the saved revision holds the bytes of `file`, or `None` where the two were not compared.
fn same_in(saved: &KnownFiles, file: &KnownFile) -> Option<bool> {
    let bytes = file.bytes.as_ref().ok()?;
    match named(saved, &file.path) {
        Some(held) => Some(held.bytes.as_ref().ok()? == bytes),
        None => holds(saved, &file.path),
    }
}

/// The text of each file by its path. A file that did not read or that is no text is empty here,
/// and its entry says so.
fn texts(files: &KnownFiles) -> Vec<(&str, &str)> {
    files
        .files
        .iter()
        .map(|file| {
            let bytes = file.bytes.as_deref().unwrap_or_default();
            let text = std::str::from_utf8(bytes).unwrap_or_default();
            (file.path.as_str(), text)
        })
        .collect()
}

/// How `file` read, in one word.
fn read_word(file: &KnownFile) -> &'static str {
    match &file.bytes {
        Ok(bytes) if std::str::from_utf8(bytes).is_ok() => "read",
        Ok(_) => "not_text",
        Err(Unread::Stray) => "not_opened",
        Err(Unread::Link) => "link",
        Err(Unread::NotRegular) => "not_regular",
        Err(Unread::TooLarge) => "too_large",
        Err(Unread::Gone) => "gone",
        Err(Unread::Unreadable) => "unreadable",
    }
}

/// The settings of each file that has any, with how the file read. A file that did not read shows
/// no settings, and one that is not there shows its defaults. `not_seen` is a file that the walk did
/// not find before it was cut, so nobody knows whether it is there.
pub(super) fn settings_of(
    roots: &Roots,
    files: &KnownFiles,
    judged: Judged,
    stand_ins: &mut StandIns,
) -> Vec<Value> {
    let mut zones = files.files.iter().filter(|file| {
        matches!(
            placement_of(file.path.as_ref()),
            Ok(Placement::Part(_, Part::Meta))
        )
    });
    shared_settings(&roots.config.path, &texts(files), judged, stand_ins)
        .into_iter()
        .map(|mut shown| {
            let file = match shown.file {
                FileKind::Zone => zones.next(),
                kind => named(files, kind.word()),
            };
            let read = match file {
                Some(file) => read_word(file),
                None if files.cut => "not_seen",
                None => "absent",
            };
            if !["absent", "read"].contains(&read) {
                shown.settings = None;
            }
            with(&shown, [("read", Value::from(read))])
        })
        .collect()
}

/// The check of each file of the config root, with how it read, and whether the saved revision
/// holds the same bytes.
fn checks_of(
    roots: &Roots,
    files: &KnownFiles,
    saved: Option<&KnownFiles>,
    stand_ins: &mut StandIns,
) -> Vec<Value> {
    let checks = shared_check(&roots.config.path, &texts(files), Judged::Change, stand_ins);
    checks
        .into_iter()
        .zip(&files.files)
        .map(|(mut shown, file)| {
            let read = read_word(file);
            // The place of a stray file is what the server refuses, and not its text.
            if !["read", "not_opened"].contains(&read) {
                shown.refused = None;
            }
            let same = saved.and_then(|saved| same_in(saved, file));
            with(
                &shown,
                [("read", Value::from(read)), ("same_as_saved", same.into())],
            )
        })
        .collect()
}

/// `shown` as JSON with `more` in it.
fn with<const N: usize>(shown: &impl Serialize, more: [(&str, Value); N]) -> Value {
    // The types of `settings` always write as a map.
    let mut value = serde_json::to_value(shown).unwrap_or_default();
    if let Value::Object(fields) = &mut value {
        fields.extend(more.map(|(key, value)| (key.to_owned(), value)));
    }
    value
}

/// The first of `entries` that take at most `room` bytes together, and how many are not here: those
/// that did not fit and the `before` that somebody left out before this. The manifest says the same
/// number of `part`.
pub(super) fn fitted(
    part: &'static str,
    mut entries: Vec<Value>,
    room: usize,
    before: usize,
    missing: &mut Vec<Missing>,
) -> (Vec<Value>, usize) {
    // Each line of an entry stands three levels deep in the file, with a comma after the entry.
    let written = |entry: &Value| {
        serde_json::to_string_pretty(entry)
            .map_or(usize::MAX, |text| text.len() + text.lines().count() * 7 + 1)
    };
    let mut used = 0usize;
    let fit = entries
        .iter()
        .take_while(|entry| {
            used = used.saturating_add(written(entry));
            used <= room
        })
        .count();
    let left_out = before.saturating_add(entries.len() - fit);
    entries.truncate(fit);
    if left_out > 0 {
        missing.push(Missing {
            left_out: Some(left_out),
            ..Missing::new(part, "too_large")
        });
    }
    (entries, left_out)
}
