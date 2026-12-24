//! `config.json`: the settings that run, and the check of each file of the config root.

use config::known_files::{self, KnownFile, KnownFiles, Unread};
use config::{Generations, Roots};
use serde::Serialize;
use serde_json::Value;
use settings::shareable::{FileKind, Judged, StandIns, shared_check, shared_settings};
use settings::zones::{Part, Placement, placement_of};

use super::Missing;

/// The most bytes of the entries of each list of the file, as they are written.
const SETTINGS_BYTES: usize = 384 * 1024;
const CHECKS_BYTES: usize = 128 * 1024;

#[derive(Debug, Serialize)]
pub(super) struct Configuration {
    settings: Option<Settings>,
    config_root: Option<ConfigRoot>,
}

#[derive(Debug, Serialize)]
struct Settings {
    /// `running`, or `config_root` where no revision runs.
    from: &'static str,
    revision: Option<u64>,
    files: Vec<Value>,
}

#[derive(Debug, Serialize)]
struct ConfigRoot {
    files: Vec<Value>,
    /// The files and folders at the top that are no configuration. The command did not open them.
    not_opened: usize,
    /// How many files of the running revision the config root lacks.
    only_in_running: Option<usize>,
}

/// Read both, and say what is missing. One value of stand-ins serves both.
pub(super) fn read(roots: &Roots) -> (Configuration, Vec<Missing>) {
    let mut missing = Vec::new();
    let mut stand_ins = StandIns::default();
    let generations = Generations::new(&roots.state.path);
    let running = match generations.current() {
        Ok(Some(revision)) => known_files::read(&generations.directory(revision))
            .map(|files| (revision.value(), files))
            .map_err(|_| "unreadable"),
        Ok(None) => Err("no_revision"),
        Err(_) => Err("unreadable"),
    };
    let running = running
        .inspect_err(|why| missing.push(Missing::new("running configuration", why)))
        .ok();
    let on_disk = known_files::read(&roots.config.path)
        .inspect_err(|_| missing.push(Missing::new("config root", "unreadable")))
        .ok();

    // A start takes the files of the config root as a change, and the running revision as it runs.
    let source = match (&running, &on_disk) {
        (Some((revision, files)), _) => Some(("running", Some(*revision), files, Judged::Running)),
        (None, Some(files)) => Some(("config_root", None, files, Judged::Change)),
        (None, None) => None,
    };
    let settings = source.map(|(from, revision, files, judged)| {
        let shown = settings_of(roots, files, judged, &mut stand_ins);
        Settings {
            from,
            revision,
            files: fitted("settings", shown, SETTINGS_BYTES, &mut missing),
        }
    });
    let config_root = on_disk.map(|files| {
        let running = running.as_ref().map(|(_, files)| files);
        let shown = checks_of(roots, &files, running, &mut stand_ins);
        ConfigRoot {
            files: fitted("config root", shown, CHECKS_BYTES, &mut missing),
            not_opened: files.others,
            only_in_running: running.map(|running| {
                let lacks = |file: &&KnownFile| named(&files, &file.path).is_none();
                running.files.iter().filter(lacks).count()
            }),
        }
    });
    let configuration = Configuration {
        settings,
        config_root,
    };
    (configuration, missing)
}

fn named<'f>(files: &'f KnownFiles, path: &str) -> Option<&'f KnownFile> {
    files.files.iter().find(|file| file.path == path)
}

/// The text of each file by its path. A file that did not read is empty here, and its entry says so.
fn texts(files: &KnownFiles) -> Vec<(&str, std::borrow::Cow<'_, str>)> {
    files
        .files
        .iter()
        .map(|file| {
            let bytes = file.bytes.as_deref().unwrap_or_default();
            (file.path.as_str(), String::from_utf8_lossy(bytes))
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
        Err(Unread::Unreadable) => "unreadable",
    }
}

/// The settings of each file that has any, with how the file read. A file that did not read shows
/// no settings, and one that is not there shows its defaults.
fn settings_of(
    roots: &Roots,
    files: &KnownFiles,
    judged: Judged,
    stand_ins: &mut StandIns,
) -> Vec<Value> {
    let texts = texts(files);
    let borrowed: Vec<(&str, &str)> = texts.iter().map(|(path, text)| (*path, &**text)).collect();
    let mut zones = files.files.iter().filter(|file| {
        matches!(
            placement_of(file.path.as_ref()),
            Ok(Placement::Part(_, Part::Meta))
        )
    });
    shared_settings(&roots.config.path, &borrowed, judged, stand_ins)
        .into_iter()
        .map(|mut shown| {
            let file = match shown.file {
                FileKind::Zone => zones.next(),
                kind => named(files, kind.word()),
            };
            let read = file.map_or("absent", read_word);
            if !["absent", "read"].contains(&read) {
                shown.settings = None;
            }
            with(&shown, [("read", Value::from(read))])
        })
        .collect()
}

/// The check of each file of the config root, with how it read, and whether the running revision
/// holds the same bytes.
fn checks_of(
    roots: &Roots,
    files: &KnownFiles,
    running: Option<&KnownFiles>,
    stand_ins: &mut StandIns,
) -> Vec<Value> {
    let texts = texts(files);
    let borrowed: Vec<(&str, &str)> = texts.iter().map(|(path, text)| (*path, &**text)).collect();
    let checks = shared_check(&roots.config.path, &borrowed, Judged::Change, stand_ins);
    checks
        .into_iter()
        .zip(&files.files)
        .map(|(mut shown, file)| {
            let read = read_word(file);
            // The place of a stray file is what the server refuses, and not its text.
            if !["read", "not_opened"].contains(&read) {
                shown.refused = None;
            }
            let same = running.map(|running| {
                file.bytes.is_ok()
                    && named(running, &file.path).is_some_and(|held| held.bytes == file.bytes)
            });
            with(
                &shown,
                [
                    ("read", Value::from(read)),
                    ("same_as_running", same.into()),
                ],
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

/// The first of `entries` that take at most `room` bytes together. The manifest says of `part` how
/// many did not fit.
pub(super) fn fitted(
    part: &'static str,
    mut entries: Vec<Value>,
    room: usize,
    missing: &mut Vec<Missing>,
) -> Vec<Value> {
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
    let left_out = entries.len() - fit;
    if left_out > 0 {
        entries.truncate(fit);
        missing.push(Missing {
            left_out: Some(left_out),
            ..Missing::new(part, "too_large")
        });
    }
    entries
}
