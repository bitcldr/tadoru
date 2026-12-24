//! The files of a configuration as they go out: the settings of each, and which of them a check
//! refuses.

use std::path::Path;

use super::entry_rows::{BLOCKING, CLIENTS, ZONE};
use super::rows::{NODE, Row, Rule, SERVER};
use super::stand_ins::{Kind, StandIn, StandIns};
use super::{SharedTable, checked_node, checked_server, shared_table};
use crate::zones::{Part, Placement};
use crate::{Blocking, ConfigError, blocking, clients, node, raw, server, zones};

/// What a file of a configuration is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    Node,
    Server,
    Blocking,
    Clients,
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
            Self::Zone => zones::META,
            Self::Records => zones::RECORDS,
            Self::Included => "included records",
            Self::Stray => "stray",
            Self::Other => "other",
        }
    }

    const fn rows(self) -> &'static [Row] {
        match self {
            Self::Node => NODE,
            Self::Server => SERVER,
            Self::Blocking => BLOCKING,
            Self::Clients => CLIENTS,
            Self::Zone => ZONE,
            Self::Records | Self::Included | Self::Stray | Self::Other => &[],
        }
    }
}

/// The settings of one file.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct SharedFile {
    pub file: FileKind,
    /// The zone of the file, where it is of one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zone: Option<StandIn>,
    /// The settings, or `None` where the check refuses the file.
    pub settings: Option<SharedTable>,
}

/// What the check says of one file.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct SharedCheck {
    pub file: FileKind,
    /// The zone of the file, where it is of one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zone: Option<StandIn>,
    /// Why the check refuses the file, or `None` where it passes.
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

/// The settings of the files of one configuration, each by its path in the config root and its
/// text: `node.toml`, `server.toml`, `blocking.toml` and `clients.toml` first, each with its
/// defaults where the configuration does not hold it, and then each `zone.toml` in the order of
/// `files`. A key of a client, a group or a zone that takes its value from another file shows as
/// not set. The other files hold no setting and are left out.
pub fn shared_settings(files: &[(&str, &str)], stand_ins: &mut StandIns) -> Vec<SharedFile> {
    link_zones(files, stand_ins);
    let single = [
        FileKind::Node,
        FileKind::Server,
        FileKind::Blocking,
        FileKind::Clients,
    ]
    .map(|kind| {
        let held = files.iter().find(|(path, _)| *path == kind.word());
        (kind, None, held.map_or("", |(_, text)| *text))
    });
    let zones = files.iter().filter_map(|(path, text)| {
        let (kind, zone) = placed(path, stand_ins);
        (kind == FileKind::Zone).then_some((kind, zone, *text))
    });
    let read: Vec<_> = single.into_iter().chain(zones).collect();
    read.into_iter()
        .map(|(file, zone, text)| SharedFile {
            file,
            zone,
            settings: checked(file, text)
                .ok()
                .map(|table| shared_table(file.rows(), &table, stand_ins)),
        })
        .collect()
}

/// What [`crate::check_file`] says of each of `files`, by its path in the config root and its text,
/// in their order. It reads one file at a time, so a conflict between two files is not here.
pub fn shared_check(files: &[(&str, &str)], stand_ins: &mut StandIns) -> Vec<SharedCheck> {
    link_zones(files, stand_ins);
    files
        .iter()
        .map(|(path, text)| {
            let (file, zone) = placed(path, stand_ins);
            let path = Path::new(path);
            let refused = zones::placement_of(path)
                .and_then(|_| crate::check_file(path, text))
                .err();
            SharedCheck {
                file,
                zone,
                refused: refused.map(|error| SharedRefusal {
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

/// Give each zone of `files` its stand-in. The name comes from the text alone, so a zone whose file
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

/// What the file at `path` is, and the stand-in of its zone.
fn placed(path: &str, stand_ins: &mut StandIns) -> (FileKind, Option<StandIn>) {
    match zones::placement_of(Path::new(path)) {
        Err(_) => (FileKind::Stray, None),
        Ok(Placement::Part(id, part)) => {
            let kind = match part {
                Part::Meta => FileKind::Zone,
                Part::Records => FileKind::Records,
                Part::Included(_) => FileKind::Included,
            };
            (kind, Some(stand_ins.name(Kind::ZoneId, id.as_str())))
        }
        Ok(Placement::Elsewhere) => {
            let kind = match path {
                node::FILE => FileKind::Node,
                server::FILE => FileKind::Server,
                blocking::FILE => FileKind::Blocking,
                clients::FILE => FileKind::Clients,
                _ => FileKind::Other,
            };
            (kind, None)
        }
    }
}

/// The settings of a file that its check passes.
fn checked(kind: FileKind, text: &str) -> Result<toml::Table, ConfigError> {
    let path = Path::new(kind.word());
    match kind {
        FileKind::Node => checked_node(text),
        FileKind::Server => checked_server(text),
        FileKind::Blocking => {
            let checked = Blocking::validate(read(path, text)?, path)?;
            crate::as_table(path, &raw::Blocking::from(&checked))
        }
        FileKind::Clients => {
            crate::check_file_of_running(path, text)?;
            crate::as_table(path, &read::<raw::Clients>(path, text)?)
        }
        FileKind::Zone => {
            crate::check_file_of_running(path, text)?;
            let mut raw: raw::Zone = read(path, text)?;
            raw.kind.get_or_insert_with(|| zones::KIND.to_owned());
            raw.enabled.get_or_insert(true);
            crate::as_table(path, &raw)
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
    /// The place `setting` of a refusal, by the keys of `rows`.
    fn of(rows: &'static [Row], setting: &str) -> Self {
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
        if self.0.is_empty() {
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
