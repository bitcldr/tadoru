//! The files of a configuration as they go out: the settings of each, and which of them a check
//! refuses.

use std::path::Path;

use super::entry_rows::{BLOCKING, CLIENTS, ZONE};
use super::rows::{NODE, Row, Rule, SERVER, SIGN_IN};
use super::stand_ins::{Kind, StandIn, StandIns};
use super::{SharedTable, checked_node, checked_server, shared_table};
use crate::zones::{Part, Placement};
use crate::{Blocking, ConfigError, blocking, clients, node, raw, server, sign_in, zones};

/// What a file of a configuration is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    Node,
    Server,
    Blocking,
    Clients,
    SignIn,
    /// The `zone.toml` of a zone.
    Zone,
    /// The records of a zone.
    Records,
    /// More records of a zone, which its records include.
    Included,
    /// A file under `zones/` where no file of a zone belongs.
    Stray,
    /// A file that the server does not read.
    Other,
}

impl FileKind {
    /// The file of a zone goes out with no folder, and a file that the server does not know with no
    /// name.
    pub const fn word(self) -> &'static str {
        match self {
            Self::Node => node::FILE,
            Self::Server => server::FILE,
            Self::Blocking => blocking::FILE,
            Self::Clients => clients::FILE,
            Self::SignIn => sign_in::FILE,
            Self::Zone => zones::META,
            Self::Records => zones::RECORDS,
            Self::Included => "included records",
            Self::Stray => "stray",
            Self::Other => "other",
        }
    }

    pub(super) const fn rows(self) -> &'static [Row] {
        match self {
            Self::Node => NODE,
            Self::Server => SERVER,
            Self::Blocking => BLOCKING,
            Self::Clients => CLIENTS,
            Self::SignIn => SIGN_IN,
            Self::Zone => ZONE,
            Self::Records | Self::Included | Self::Stray | Self::Other => &[],
        }
    }
}

/// How the check judges a set of files. The server runs some settings that it refuses in a change, and
/// it logs a warning for each one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Judged {
    /// As a start reads the configuration that runs.
    Running,
    /// As a change that somebody submits.
    Change,
}

/// The settings of one file.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct SharedFile {
    pub file: FileKind,
    /// The zone of the file, where it is of one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zone: Option<StandIn>,
    /// The settings, or `None` where [`shared_check`] refuses the file, judged in the same way.
    pub settings: Option<SharedTable>,
}

/// What the check says of one file.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct SharedCheck {
    pub file: FileKind,
    /// The zone of the file, where it is of one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zone: Option<StandIn>,
    /// Why the check refuses the file, or `None` where it passes and where the server does not read
    /// the file.
    pub refused: Option<SharedRefusal>,
}

/// Where a check refuses a file. The words of the refusal stay out, because they can repeat a
/// value.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct SharedRefusal {
    pub setting: Option<SharedSetting>,
    pub line: Option<usize>,
    /// The rule that the file breaks, where it has a name.
    pub rule: Option<&'static str>,
}

/// The place of a setting, such as `source[2].min_rules`, by the keys of its rows. A place that no
/// row names is `other`, because a key can be a text of the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedSetting(Vec<(&'static str, Option<usize>)>);

/// The settings of the files of one configuration, each by its path in the config root `root` and
/// its text: `node.toml`, `server.toml`, `blocking.toml`, `clients.toml` and `sign-in.toml` first, each
/// with its defaults where the configuration does not hold it, and then each `zone.toml` in the order of
/// `files`. The other files hold no setting and are left out. A list shows its first 256 entries and
/// says how many it left out.
///
/// The defaults of the first five files are filled in, and those that each list, client, group and
/// zone has of its own: `action` and `private` of a list, `blocking` of a group, `group` of a client,
/// `kind` and `enabled` of a zone. Another key that the file leaves out shows as not set.
///
/// `judged` says how the check takes the files, and a file that it refuses shows no settings. The
/// check of a list with a `path` looks at each step of it under `root`.
pub fn shared_settings(
    root: &Path,
    files: &[(&str, &str)],
    judged: Judged,
    stand_ins: &mut StandIns,
) -> Vec<SharedFile> {
    link_zones(files, stand_ins);
    let single = [
        FileKind::Node,
        FileKind::Server,
        FileKind::Blocking,
        FileKind::Clients,
        FileKind::SignIn,
    ]
    .map(|kind| {
        let held = files.iter().find(|(path, _)| *path == kind.word());
        (kind, kind.word(), held.map_or("", |(_, text)| *text))
    });
    // A file with no settings takes no stand-in, so it changes no number.
    let zones = files
        .iter()
        .filter(|(path, _)| placed(path).0 == FileKind::Zone)
        .map(|(path, text)| (FileKind::Zone, *path, *text));
    single
        .into_iter()
        .chain(zones)
        .map(|(file, path, text)| SharedFile {
            file,
            zone: zone_of(path, stand_ins),
            settings: checked(root, path, text, judged)
                .ok()
                .map(|table| shared_table(file.rows(), &table, stand_ins)),
        })
        .collect()
}

/// What the check of one file says of each of `files`, by its path in the config root `root` and its
/// text, in their order. It reads one file at a time, so a conflict between two files is not here. A
/// file that the server does not read is not checked. `judged` says how the others are. The check of
/// a list with a `path` looks at each step of it under `root`.
pub fn shared_check(
    root: &Path,
    files: &[(&str, &str)],
    judged: Judged,
    stand_ins: &mut StandIns,
) -> Vec<SharedCheck> {
    link_zones(files, stand_ins);
    files
        .iter()
        .map(|(path, text)| {
            let file = placed(path).0;
            SharedCheck {
                file,
                zone: zone_of(path, stand_ins),
                refused: check(root, path, text, judged)
                    .err()
                    .map(|error| SharedRefusal {
                        setting: error
                            .setting
                            .map(|setting| SharedSetting::of(file.rows(), &setting)),
                        line: error.line,
                        rule: error.rule.map(crate::error::Rule::token),
                    }),
            }
        })
        .collect()
}

/// Join the id and the name of each zone of `files`. The name comes from the text alone, so a zone whose file
/// a check refuses has one too.
fn link_zones(files: &[(&str, &str)], stand_ins: &mut StandIns) {
    for (path, text) in files {
        if let Ok(Placement::Part(id, Part::Meta)) = zones::placement_of(Path::new(path)) {
            let table: toml::Table = toml::from_str(text).unwrap_or_default();
            let name = table.get("name").and_then(toml::Value::as_str);
            stand_ins.link_zone(id.as_str(), name);
        }
    }
}

/// What the file at `path` is, and the zone that it is of.
pub(super) fn placed(path: &str) -> (FileKind, Option<zone::ZoneId>) {
    match zones::placement_of(Path::new(path)) {
        Err(_) => (FileKind::Stray, None),
        Ok(Placement::Part(id, part)) => {
            let kind = match part {
                Part::Meta => FileKind::Zone,
                Part::Records => FileKind::Records,
                Part::Included(_) => FileKind::Included,
            };
            (kind, Some(id))
        }
        Ok(Placement::Elsewhere) => {
            let kind = match path {
                node::FILE => FileKind::Node,
                server::FILE => FileKind::Server,
                blocking::FILE => FileKind::Blocking,
                clients::FILE => FileKind::Clients,
                sign_in::FILE => FileKind::SignIn,
                _ => FileKind::Other,
            };
            (kind, None)
        }
    }
}

pub(super) fn zone_of(path: &str, stand_ins: &mut StandIns) -> Option<StandIn> {
    placed(path)
        .1
        .map(|id| stand_ins.name(Kind::ZoneId, id.as_str()))
}

/// The one check of a file, for its settings and for its refusal.
fn check(root: &Path, path: &str, text: &str, judged: Judged) -> Result<(), ConfigError> {
    let relative = Path::new(path);
    let check_file = match judged {
        Judged::Running => crate::check_file_of_running,
        Judged::Change => crate::check_file,
    };
    match placed(path).0 {
        // A copy such as `old/node.toml` has the name of a file that the server reads, and
        // `check_file` goes by the name alone.
        FileKind::Other => Ok(()),
        FileKind::Stray => zones::placement_of(relative).map(|_| ()),
        // The records of a zone are known by the path from the root, and their check opens nothing.
        FileKind::Records | FileKind::Included => check_file(relative, text),
        FileKind::Node
        | FileKind::Server
        | FileKind::Blocking
        | FileKind::Clients
        | FileKind::SignIn
        | FileKind::Zone => check_file(&root.join(path), text),
    }
}

/// The settings of a file that its check passes, with the defaults that are its own.
fn checked(
    root: &Path,
    path: &str,
    text: &str,
    judged: Judged,
) -> Result<toml::Table, ConfigError> {
    check(root, path, text, judged)?;
    let file = &root.join(path);
    match placed(path).0 {
        FileKind::Node => checked_node(text),
        FileKind::Server => checked_server(text),
        FileKind::Blocking => {
            let mut raw = raw::Blocking::from(&Blocking::validate(read(file, text)?, file)?);
            for source in raw.source.iter_mut().flatten() {
                source.action.get_or_insert_with(|| "block".to_owned());
                source.private.get_or_insert(false);
            }
            crate::as_table(file, &raw)
        }
        FileKind::Clients => {
            let mut raw: raw::Clients = read(file, text)?;
            for client in raw.client.iter_mut().flatten() {
                client.group.get_or_insert_with(|| "default".to_owned());
            }
            for group in raw.group.iter_mut().flatten() {
                group.blocking.get_or_insert(true);
            }
            crate::as_table(file, &raw)
        }
        FileKind::SignIn => {
            let checked = sign_in::from_text(text, file)?;
            let mut table = crate::as_table(file, &raw::SignIn::from(&checked))?;
            // An empty text is the same as none, so it does not go out as one that is set.
            if let Some(oidc) = table.get_mut("oidc").and_then(toml::Value::as_table_mut) {
                oidc.retain(|_, value| value.as_str() != Some(""));
            }
            Ok(table)
        }
        FileKind::Zone => {
            let mut raw: raw::Zone = read(file, text)?;
            raw.kind.get_or_insert_with(|| zones::KIND.to_owned());
            raw.enabled.get_or_insert(true);
            crate::as_table(file, &raw)
        }
        FileKind::Records | FileKind::Included | FileKind::Stray | FileKind::Other => {
            Ok(toml::Table::new())
        }
    }
}

fn read<T: serde::de::DeserializeOwned>(path: &Path, text: &str) -> Result<T, ConfigError> {
    toml::from_str(text).map_err(|error| ConfigError::unparsable(path, &error, text))
}

impl SharedSetting {
    /// Whether no row names the place.
    pub(super) fn is_other(&self) -> bool {
        self.0.is_empty()
    }

    /// The place `setting` of a refusal, by the keys of `rows`.
    pub(super) fn of(rows: &'static [Row], setting: &str) -> Self {
        let parts: Vec<(&str, Option<usize>)> = setting.split('.').map(part).collect();
        let mut place = Vec::new();
        let (mut rows, mut rest) = (rows, parts.as_slice());
        while let Some(((key, at), after)) = rest.split_first() {
            let Some(row) = row_of(rows, key) else { break };
            place.push((row.key, *at));
            let Rule::Table(inner) = row.rule else { break };
            // A refusal of a group names it, as `group.<name>.sources` does. The name stays out.
            let named = at.is_none()
                && matches!(after, [_, (key, _), ..] if row_of(inner, key).is_some())
                && !matches!(after, [(key, _), ..]
                    if row_of(inner, key).is_some_and(|row| matches!(row.rule, Rule::Table(_))));
            (rows, rest) = (inner, if named { &after[1..] } else { after });
        }
        // Some refusals of an entry name its key alone, such as `name`.
        if place.is_empty()
            && let [(key, at)] = parts.as_slice()
            && let Some(key) = key_below(rows, key)
        {
            place.push((key, *at));
        }
        Self(place)
    }
}

/// A part of a dotted place: a key, with the number of an entry of a list after it.
fn part(text: &str) -> (&str, Option<usize>) {
    text.strip_suffix(']')
        .and_then(|text| text.split_once('['))
        .and_then(|(key, at)| Some((key, Some(at.parse().ok()?))))
        .unwrap_or((text, None))
}

fn row_of(rows: &'static [Row], key: &str) -> Option<&'static Row> {
    rows.iter().find(|row| row.key == key)
}

/// `key` as a row of any table below `rows` spells it.
fn key_below(rows: &'static [Row], key: &str) -> Option<&'static str> {
    rows.iter().find_map(|row| match row.rule {
        Rule::Table(inner) => row_of(inner, key)
            .map(|row| row.key)
            .or_else(|| key_below(inner, key)),
        _ => None,
    })
}

impl std::fmt::Display for SharedSetting {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.is_other() {
            return formatter.write_str("other");
        }
        for (step, (key, at)) in self.0.iter().enumerate() {
            if step > 0 {
                formatter.write_str(".")?;
            }
            formatter.write_str(key)?;
            if let Some(at) = at {
                write!(formatter, "[{at}]")?;
            }
        }
        Ok(())
    }
}

impl serde::Serialize for SharedSetting {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl serde::Serialize for FileKind {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.word())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
