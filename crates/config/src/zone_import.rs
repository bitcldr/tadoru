//! The import of a master file as the records of a zone: the check of its text, and the change of
//! the files of the zone that it makes.
//!
//! `tadoru zone import` with the server stopped and `PUT /api/zones/{id}/import` share both, so
//! the two give the same refusals and send the same `Batch` through the command write path.

use std::path::Path;

use crate::command::Payload;
use crate::generation::Digests;

/// The most text of an imported file: the bound of one master file.
pub const MAX_IMPORT_BYTES: u64 = settings::MAX_ZONE_FILE_BYTES;

/// Why the text of an imported file is no zone.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ImportRefused {
    /// An `$INCLUDE` line, which names a file on the machine that the zone came from.
    #[error(
        "line {line}: an $INCLUDE names a file on the machine this zone came from. An imported \
         file holds all the records of its zone, so write the records of that file in place of \
         the line"
    )]
    Include { line: usize },
    /// A line that does not read.
    #[error("line {line}: {problem}")]
    Line { line: usize, problem: String },
    /// A text that reads and is no zone, such as one with no SOA record at its apex.
    #[error("{0}")]
    Zone(String),
}

/// Check `text` as the records of zone `id` at `apex`, as one file that holds them all. The text is
/// a new text, so a backslash right before a CRLF line end and a backslash at its very
/// end that escapes nothing are refused, before any answer of no change.
pub fn checked(
    id: &zone::ZoneId,
    apex: dns_proto::Name<'static>,
    text: &str,
) -> Result<(), ImportRefused> {
    use zone::Problem;
    // The check of a new text comes before the reader, which takes a backslash before a CRLF line
    // end of an earlier line with a warning and refuses one before an LF of a later line, so the
    // first such line is the one named.
    let read = zone::Zone::check_new_text(id, settings::zones::RECORDS, text)
        .and_then(|()| zone::Zone::read_unwarned(id.clone(), apex, text).map(drop));
    match read {
        Ok(()) => Ok(()),
        Err(zone::ZoneError::Line {
            line,
            problem:
                Problem::IncludeName { .. }
                | Problem::IncludeMissing { .. }
                | Problem::IncludeLoop { .. }
                | Problem::IncludeDepth { .. }
                | Problem::TooManyFiles { .. },
            ..
        }) => Err(ImportRefused::Include { line }),
        Err(zone::ZoneError::Line { line, problem, .. }) => Err(ImportRefused::Line {
            line,
            problem: problem.to_string(),
        }),
        Err(other) => Err(ImportRefused::Zone(other.to_string())),
    }
}

/// What an import does: make a zone that answers for `name`, with the scheme `serial` where the
/// import names one, or replace the records of a zone that exists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Import {
    Make {
        name: String,
        serial: Option<zone::SerialScheme>,
    },
    Replace,
}

/// The `zone.toml` of a zone that an import makes at `name`: the name as one TOML string, so no
/// text of the request becomes a key, the kind `primary`, and `serial` where the import names a
/// scheme. With no scheme, the text is the one of the build before `serial`, so the identity of
/// a keyed import of today stays the same.
pub fn meta_text(name: &str, serial: Option<zone::SerialScheme>) -> String {
    let mut text = format!(
        "name = {}\nkind = \"{}\"\n",
        toml::Value::String(name.to_owned()),
        settings::zones::KIND
    );
    if let Some(scheme) = serial {
        text.push_str(&format!(
            "serial = \"{}\"\n",
            settings::zone_defaults::serial_word(scheme)
        ));
    }
    text
}

/// The digest of the text of an import, as the record of a revision names the digest of each
/// file: so a replace tells the text from the `records.zone` it replaces without a read of that
/// file.
pub fn digest(text: &[u8]) -> [u8; 32] {
    crate::generation::digest_of(text)
}

/// The change of an import of `text`, whose digest is `digest`, as zone `id`, over `held`, the
/// files of the running revision with the digest of each, as its record names them. `None` where
/// nothing changes: a replace with the same text and no other master file.
///
/// A make creates `zone.toml` and `records.zone` together. A replace replaces `records.zone` and
/// deletes every other master file of the zone, because the file holds every record and no line
/// of it reads them. The caller checks first that the zone is new or held.
pub fn payload(
    id: &zone::ZoneId,
    import: &Import,
    text: String,
    digest: &[u8; 32],
    held: &Digests,
) -> Option<Payload> {
    let directory = Path::new(crate::ZONES_DIR).join(id.as_str());
    let records_path = directory.join(settings::zones::RECORDS);
    match import {
        Import::Make { name, serial } => Some(Payload::Batch(vec![
            Payload::CreateFile {
                path: directory.join(settings::zones::META),
                content: meta_text(name, *serial),
            },
            Payload::CreateFile {
                path: records_path,
                content: text,
            },
        ])),
        Import::Replace => {
            let mut changes: Vec<Payload> = held
                .keys()
                .filter(|path| {
                    matches!(
                        settings::zones::placement_of(path),
                        Ok(settings::zones::Placement::Part(owner, settings::zones::Part::Included(_)))
                            if &owner == id
                    )
                })
                .map(|path| Payload::DeleteFile { path: path.clone() })
                .collect();
            if held.get(&records_path) != Some(digest) {
                changes.push(Payload::ReplaceFile {
                    path: records_path,
                    content: text,
                });
            }
            match changes.len() {
                0 => None,
                1 => changes.pop(),
                _ => Some(Payload::Batch(changes)),
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    const TEXT: &str = "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\n\
                        ns IN A 192.0.2.1\n";

    fn id() -> zone::ZoneId {
        zone::ZoneId::new("home-arpa").unwrap()
    }

    fn apex() -> dns_proto::Name<'static> {
        dns_proto::Name::from_text("home.arpa").unwrap()
    }

    /// A text that reads passes. An `$INCLUDE` gets its own refusal, and so does a line that does
    /// not read, with its number, and a text that is no zone.
    #[test]
    fn the_text_of_an_import_is_checked_as_one_whole_file() {
        assert_eq!(checked(&id(), apex(), TEXT), Ok(()));
        let included = format!("{TEXT}$INCLUDE hosts.zone\n");
        assert_eq!(
            checked(&id(), apex(), &included),
            Err(ImportRefused::Include { line: 5 })
        );
        let broken = format!("{TEXT}printer IN A 300.1.1.1\n");
        assert!(matches!(
            checked(&id(), apex(), &broken),
            Err(ImportRefused::Line { line: 5, .. })
        ));
        assert!(matches!(
            checked(&id(), apex(), "$TTL 300\n@ IN NS ns\n"),
            Err(ImportRefused::Zone(_))
        ));
    }

    /// A text whose ZONEMD record does not match its records passes the check: the check reads the
    /// text and makes no digest, and the zone that the import makes warns when it is read.
    #[test]
    fn a_zone_with_a_stale_zonemd_passes_the_check() {
        let stale = format!("{TEXT}@ IN ZONEMD 1 1 1 {}\n", "ab".repeat(48));
        assert_eq!(checked(&id(), apex(), &stale), Ok(()));
    }

    /// The text of an import is a new text, so a backslash at its very end that escapes nothing is
    /// refused with its line, though the zone would load it. The command line and the
    /// route check the text before their answer of no change, so the same text again meets it too.
    /// Two backslashes, and a backslash in a comment at the end, pass.
    #[test]
    fn an_import_that_ends_in_a_lone_backslash_is_refused() {
        let ended = format!("{TEXT}note IN TXT a\\");
        assert!(zone::Zone::read(id(), apex(), &ended).is_ok(), "it loads");
        assert_eq!(
            checked(&id(), apex(), &ended),
            Err(ImportRefused::Line {
                line: 5,
                problem: String::from(
                    "the file ends in a backslash that escapes nothing. Remove it if it was not \
                     meant, or write \"\" for an empty word or \\\\ for a backslash"
                ),
            })
        );
        assert_eq!(
            checked(&id(), apex(), &format!("{TEXT}note IN TXT a\\\\")),
            Ok(())
        );
        assert_eq!(
            checked(&id(), apex(), &format!("{TEXT}note IN TXT a ; \\")),
            Ok(())
        );
    }

    /// A make that names a scheme writes it as `serial` of `zone.toml`, after the kind, and the
    /// file checks as a `zone.toml`. The control: a make that names none writes the text of the
    /// build before `serial`.
    #[test]
    fn a_make_writes_the_serial_it_names() {
        let meta = Path::new("zones/home-arpa/zone.toml");
        for (scheme, line) in [
            (zone::SerialScheme::Increment, "serial = \"increment\"\n"),
            (zone::SerialScheme::UnixTime, "serial = \"unixtime\"\n"),
            (zone::SerialScheme::Date, "serial = \"date\"\n"),
        ] {
            let text = meta_text("home.arpa", Some(scheme));
            assert_eq!(
                text,
                format!("name = \"home.arpa\"\nkind = \"primary\"\n{line}")
            );
            settings::check_file(meta, &text).unwrap();
        }
        assert_eq!(
            meta_text("home.arpa", None),
            "name = \"home.arpa\"\nkind = \"primary\"\n"
        );
    }

    /// A make creates both files. A replace replaces `records.zone` and deletes the other master
    /// files of the zone alone, and the same text with no other file changes nothing.
    #[test]
    fn an_import_makes_or_replaces_the_files_of_its_zone() {
        let make = Import::Make {
            name: String::from("home.arpa"),
            serial: None,
        };
        let digest = super::digest(TEXT.as_bytes());
        let made = payload(&id(), &make, TEXT.into(), &digest, &Digests::new()).unwrap();
        let Payload::Batch(members) = made else {
            panic!("a make is one batch");
        };
        assert_eq!(
            members,
            [
                Payload::CreateFile {
                    path: PathBuf::from("zones/home-arpa/zone.toml"),
                    content: String::from("name = \"home.arpa\"\nkind = \"primary\"\n"),
                },
                Payload::CreateFile {
                    path: PathBuf::from("zones/home-arpa/records.zone"),
                    content: TEXT.into(),
                },
            ]
        );
        let records = PathBuf::from("zones/home-arpa/records.zone");
        let mut held: Digests = [
            ("zones/home-arpa/zone.toml", &b"meta"[..]),
            ("zones/home-arpa/records.zone", b"old"),
            ("zones/home-arpa/hosts.zone", b"hosts"),
            ("zones/other/hosts.zone", b"other"),
            ("server.toml", b"server"),
        ]
        .into_iter()
        .map(|(path, bytes)| (PathBuf::from(path), super::digest(bytes)))
        .collect();
        let replace = |held: &Digests| payload(&id(), &Import::Replace, TEXT.into(), &digest, held);
        let replaced = replace(&held).unwrap();
        assert_eq!(
            replaced,
            Payload::Batch(vec![
                Payload::DeleteFile {
                    path: PathBuf::from("zones/home-arpa/hosts.zone"),
                },
                Payload::ReplaceFile {
                    path: PathBuf::from("zones/home-arpa/records.zone"),
                    content: TEXT.into(),
                },
            ])
        );
        // The same text, told by its digest alone, and the other master file still there.
        held.insert(records, digest);
        assert_eq!(
            replace(&held),
            Some(Payload::DeleteFile {
                path: PathBuf::from("zones/home-arpa/hosts.zone"),
            })
        );
        held.remove(Path::new("zones/home-arpa/hosts.zone"));
        assert_eq!(replace(&held), None);
    }
}
