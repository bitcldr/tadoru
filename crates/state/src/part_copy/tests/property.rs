//! A seeded property test of the copy: a source with random bytes, or with random schema text, is
//! refused or copied whole, and the copy never panics and never takes a schema that is not the one
//! of the part.

use std::path::Path;

use rusqlite::Connection;
use sqlite_base::part::Part;

use super::{alone, attached, copied, rows, tables};
use crate::part_copy::{CopyError, Source};

/// A small generator of numbers with a fixed seed, so a failure is the same in every run.
struct Draw(u64);

impl Draw {
    fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, bound: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(bound).unwrap()).unwrap()
    }
}

/// The words of the random schema text: keywords, the names of the part, quotes and punctuation.
const WORDS: [&str; 24] = [
    "CREATE", "TABLE", "TRIGGER", "VIEW", "INDEX", "points", "times", "zone", "AS", "SELECT",
    "FROM", "ON", "BEGIN", "END", ";", "(", ")", ",", "'", "\"", "DELETE", "x", "INTEGER", "CHECK",
];

/// The times of two zones, alone, as an archive carries them.
fn source(dir: &Path) -> std::path::PathBuf {
    let path = alone(dir, Part::RecordTimes);
    Connection::open(&path)
        .unwrap()
        .execute_batch(
            "INSERT INTO points VALUES ('a', randomblob(16), 1, randomblob(32), randomblob(32), NULL, 0),
                                       ('b', randomblob(16), 2, randomblob(32), randomblob(32), NULL, 0);
             INSERT INTO times VALUES ('a', randomblob(32), 60, 0, 1), ('b', randomblob(32), 60, 1, 2);",
        )
        .unwrap();
    path
}

/// Random octets anywhere in the file: a source that SQLite attaches is copied whole or is a part
/// that does not read, never a failure, which would say nothing of the part. A copy that takes the
/// part holds each row of the source, read apart by a connection of its own, with its rowid and its
/// values. Break: leave one row of a table out of the copy, and an accepted copy differs.
#[test]
fn a_source_with_random_bytes_is_refused_or_copied_whole() {
    let dir = tempfile::tempdir().unwrap();
    let clean = std::fs::read(source(dir.path())).unwrap();
    let mut draw = Draw(0x005e_ed0f_c097);
    let (mut taken, mut refused) = (0, 0);
    for run in 0..300 {
        let mut bytes = clean.clone();
        for _ in 0..1 + draw.below(8) {
            let at = draw.below(bytes.len());
            bytes[at] = u8::try_from(draw.below(256)).unwrap();
        }
        let path = dir.path().join(format!("source-{run}.sqlite"));
        std::fs::write(&path, &bytes).unwrap();
        let probe = Connection::open_in_memory().unwrap();
        if probe
            .execute("ATTACH DATABASE ?1 AS probe", [path.to_str().unwrap()])
            .is_err()
        {
            refused += 1;
            continue;
        }
        drop(probe);
        let (found, connection) = copied(dir.path(), &path, Part::RecordTimes, Source::Alone);
        match found {
            Ok(_) => {
                taken += 1;
                assert_eq!(
                    tables(&connection, "main", Part::RecordTimes),
                    ["points", "times"]
                );
                let apart =
                    Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
                        .unwrap();
                for table in ["points", "times"] {
                    assert_eq!(
                        rows(&connection, "main", table),
                        rows(&apart, "main", table),
                        "run {run}: {table}"
                    );
                }
            }
            Err(error @ CopyError::Failed { .. }) => panic!("run {run}: {error}"),
            Err(CopyError::Unread { .. } | CopyError::FromTheFuture { .. }) => {
                refused += 1;
                assert_eq!(
                    tables(&connection, "main", Part::RecordTimes),
                    Vec::<String>::new()
                );
            }
        }
    }
    assert!(taken > 0 && refused > 0, "{taken} taken, {refused} refused");
}

/// Random schema text in the place of the text of a table or an index of the part never copies,
/// whether SQLite parses it or not: the attach refuses a schema that SQLite cannot parse as damage,
/// and the copy refuses a text that it parses as a part that does not read. No text of it runs.
#[test]
fn random_schema_text_never_copies() {
    let dir = tempfile::tempdir().unwrap();
    let clean = source(dir.path());
    let names: Vec<String> = Connection::open(&clean)
        .unwrap()
        .prepare("SELECT name FROM sqlite_master WHERE sql IS NOT NULL AND name <> 'schema_parts'")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let mut draw = Draw(0x000b_ad5c_4e3a);
    let (mut parsed, mut damaged) = (0, 0);
    for run in 0..200 {
        let path = dir.path().join(format!("schema-{run}.sqlite"));
        std::fs::copy(&clean, &path).unwrap();
        let name = &names[draw.below(names.len())];
        let text: Vec<&str> = (0..1 + draw.below(12))
            .map(|_| WORDS[draw.below(WORDS.len())])
            .collect();
        let text = text.join(" ");
        let writer = Connection::open(&path).unwrap();
        writer.execute_batch("PRAGMA writable_schema = ON").unwrap();
        writer
            .execute(
                "UPDATE sqlite_master SET sql = ?2 WHERE name = ?1",
                [name.as_str(), &text],
            )
            .unwrap();
        drop(writer);
        let (connection, attach) = attached(dir.path(), &path);
        match attach {
            Err(refused) => {
                damaged += 1;
                assert_eq!(
                    refused.sqlite_error_code(),
                    Some(rusqlite::ErrorCode::DatabaseCorrupt),
                    "{name} {text:?}: {refused}"
                );
            }
            Ok(_) => {
                parsed += 1;
                let plan = crate::part_copy::PartCopy {
                    part: Part::RecordTimes,
                    steps: crate::record_times::MIGRATIONS,
                    from: "source",
                    into: "main",
                    source: Source::Alone,
                };
                let found = crate::part_copy::copy(&connection, &plan, || Ok(()));
                assert!(
                    matches!(found, Err(CopyError::Unread { .. })),
                    "{name} {text:?}: {found:?}"
                );
            }
        }
        let made: i64 = connection
            .query_row(
                "SELECT count(*) FROM main.sqlite_master WHERE name <> 'schema_parts'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(made, 0, "{text:?}");
    }
    assert!(damaged > 0, "{parsed} parsed, {damaged} damaged");
}
