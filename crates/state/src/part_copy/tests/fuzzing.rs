//! The checks of the fuzz target `part_copy`, run on named inputs, on its seeds and on its
//! regressions. A crafted source never has a text of its own run, and a source is refused or
//! copied whole.

use std::path::{Path, PathBuf};

use sqlite_base::part::Part;

use super::{alone, copied, fill};
use crate::part_copy::Source;
use crate::part_copy::fuzzing::{Outcome, copy_for_fuzzing, crafted, file, fill_signing};

/// A view that calls the marker, on a table of the part.
const VIEW: &str = "CREATE VIEW crafted AS SELECT $";
/// A trigger that calls the marker, on a table of the part.
const TRIGGER: &str = "CREATE TRIGGER crafted AFTER INSERT ON times BEGIN SELECT $; END";
/// The text of `times` with a generated column that calls the marker, which the copy reads if it
/// takes the text of the source for its own.
const GENERATED: &str = "CREATE TABLE times (
            zone   TEXT NOT NULL REFERENCES points (zone) ON DELETE CASCADE,
            digest BLOB NOT NULL CHECK (length(digest) = 32),
            ttl    INTEGER AS ($) VIRTUAL,
            off    INTEGER NOT NULL CHECK (off IN (0, 1)),
            at     INTEGER NOT NULL CHECK (at BETWEEN 1 AND 253402300799),
            PRIMARY KEY (zone, digest)
        ) STRICT, WITHOUT ROWID";

/// The inputs of the named tests: each is a valid source of the times of the records with one
/// text of the source in it, and whether the copy takes it: a view that belongs to no part of a
/// whole file is another part's, and the copy leaves it. The object 1 is `times`, and 0 is `points`.
fn crafted_inputs() -> Vec<(&'static str, bool, Vec<u8>)> {
    let alone = Source::Alone;
    let part = Part::RecordTimes;
    vec![
        ("view", false, crafted(part, alone, false, 0, VIEW)),
        ("trigger", false, crafted(part, alone, false, 0x81, TRIGGER)),
        ("generated", false, crafted(part, alone, true, 1, GENERATED)),
        (
            "whole-view",
            true,
            crafted(part, Source::Whole, false, 0, VIEW),
        ),
        (
            "whole-generated",
            false,
            crafted(part, Source::Whole, true, 1, GENERATED),
        ),
    ]
}

/// A text of the source that calls the marker, as a view, a trigger or a generated column, is
/// never run: the copy refuses the source or leaves the text, and the harness saw no call of the
/// marker and no run of the generated column. Break: let the hold of the schema pass whatever it
/// finds, and the read of `times` computes the generated `ttl`, which calls `tripwire()`, so the flag
/// fails the run; or prepare a statement on the view of the source, and the authorizer sees the marker.
#[test]
fn a_text_of_the_source_that_calls_the_marker_is_never_run() {
    for (name, taken, input) in crafted_inputs() {
        let found = copy_for_fuzzing(&input);
        match taken {
            true => assert!(matches!(found, Outcome::Copied(_)), "{name}: {found:?}"),
            false => assert_eq!(found, Outcome::Refused, "{name}"),
        }
    }
}

/// The text of `times` itself in its place leaves a source that the copy takes, and the harness
/// puts a row in each table of the times of the records, so the copy of the rows is on trial: the
/// generated column above reads those rows. Break: a harness that makes no row, and the copy of
/// `times` in the named test reads nothing.
#[test]
fn the_harness_source_holds_a_row_in_each_table() {
    let dir = tempfile::tempdir().unwrap();
    let path = alone(dir.path(), Part::RecordTimes);
    let own: String = rusqlite::Connection::open(path)
        .unwrap()
        .query_row(
            "SELECT sql FROM sqlite_master WHERE name = 'times'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let input = crafted(Part::RecordTimes, Source::Alone, true, 1, &own);
    let found = copy_for_fuzzing(&input);
    assert!(
        matches!(found, Outcome::Copied(copied) if copied.rows == 2),
        "{found:?}"
    );
}

/// The valid file of a part, as the input of a source of bytes, is copied whole: a refusal above is
/// the refusal of the text.
#[test]
fn the_source_of_the_harness_without_a_crafted_text_is_copied_whole() {
    let dir = tempfile::tempdir().unwrap();
    let bytes = std::fs::read(alone(dir.path(), Part::RecordTimes)).unwrap();
    let input = file(Part::RecordTimes, Source::Alone, &bytes);
    let found = copy_for_fuzzing(&input);
    assert!(
        matches!(found, Outcome::Copied(copied) if copied.version == 2),
        "{found:?}"
    );
}

fn directory(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fuzz")
        .join(name)
        .join("part_copy")
}

/// The seeds of the target, written where somebody asks for them:
/// `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p state seeds_for_the_copy`. They are the file of each
/// part, with a row but for the ledger, the file of the times of the records beside the other parts, the same file
/// with a byte of its schema changed, and the crafted sources of the named tests.
#[test]
fn seeds_for_the_copy() {
    if std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_none() {
        return;
    }
    let seeds = directory("seeds");
    std::fs::create_dir_all(&seeds).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mut written = Vec::new();
    for part in [
        Part::Auth,
        Part::Control,
        Part::Serials,
        Part::RecordTimes,
        Part::QueryLog,
    ] {
        let path = alone(dir.path(), part);
        // The row of the ledger is 1 MiB, far too large for a seed.
        if part != Part::Control {
            fill(&rusqlite::Connection::open(&path).unwrap(), part);
        }
        // The rules of the tables of the signing refuse the rows of `fill`.
        if part == Part::Serials {
            fill_signing(&rusqlite::Connection::open(&path).unwrap());
        }
        let bytes = std::fs::read(&path).unwrap();
        written.push((format!("file-{part}"), file(part, Source::Alone, &bytes)));
    }
    let times = std::fs::read(dir.path().join(crate::older_build::RECORD_TIMES)).unwrap();
    let mut damaged = times.clone();
    let at = damaged
        .windows(5)
        .position(|window| window == b"times")
        .unwrap();
    damaged[at] = b'T';
    written.push((
        String::from("file-record_times-damaged"),
        file(Part::RecordTimes, Source::Alone, &damaged),
    ));
    for (name, _, input) in crafted_inputs() {
        written.push((format!("crafted-{name}"), input));
    }
    for (name, input) in written {
        std::fs::write(seeds.join(name), input).unwrap();
    }
}

/// The seed of the part `serials` brings a row in each table of the signing to the copy, with frames
/// that need an overflow page, and the reader of a copy takes the copy of it. Breaks: a seed from
/// `fill` alone, whose rows the rules of those tables refuse, and the tables of the seed are empty.
/// A row of the witness with an apex that is no name, and the reader stops before the signing.
#[test]
fn the_seed_of_the_witness_brings_the_rows_of_the_signing() {
    let seed = std::fs::read(directory("seeds").join("file-serials")).unwrap();
    let at = seed
        .windows(16)
        .position(|window| window == b"SQLite format 3\0")
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("seed.sqlite");
    std::fs::write(&path, &seed[at..]).unwrap();
    let connection = rusqlite::Connection::open(&path).unwrap();
    let one = |select: &str| {
        connection
            .query_row(select, [], |row| row.get::<_, i64>(0))
            .unwrap()
    };
    for (table, rows) in [
        ("served_signed", 1),
        ("signing_holds", 1),
        ("signing_waits", 2),
        ("signing_parent", 2),
        ("signing_servers", 2),
        ("signing_rollovers", 1),
        ("signing_facts", 2),
        ("signing_lists", 2),
        ("signing_decisions", 4),
        ("signing_targets", 6),
    ] {
        assert_eq!(
            one(&format!("SELECT COUNT(*) FROM {table}")),
            rows,
            "{table}"
        );
    }
    assert_eq!(
        one("SELECT COUNT(*) FROM store WHERE last_restore IS NOT NULL"),
        1
    );
    assert_eq!(one("SELECT SUM(names_servers) FROM signing_facts"), 1);
    let page = one("PRAGMA page_size");
    assert!(one("SELECT MAX(length(frames)) FROM signing_targets") > page);
    let found = copy_for_fuzzing(&seed);
    assert!(
        matches!(found, Outcome::Copied(copied) if copied.rows >= 10),
        "{found:?}"
    );
    let (result, copy) = copied(dir.path(), &path, Part::Serials, Source::Alone);
    assert_eq!(result.unwrap().rows, 25);
    let (_, rows) = crate::state_file::witness_rows_read(&copy)
        .unwrap()
        .unwrap();
    assert_eq!(rows.rows.len(), 1);
    assert_eq!(rows.signing.decisions.len(), 4);
}

/// A text cell that is not UTF-8 reads on both sides, so the rows are compared and equal. The
/// column `serials.name` has no check, so one byte of it can be a byte that no UTF-8 text holds.
/// Break: read each cell as a `Value`, and neither side reads, which the harness now refuses.
#[test]
fn a_text_cell_that_is_not_utf8_is_copied_and_compared() {
    let dir = tempfile::tempdir().unwrap();
    let path = alone(dir.path(), Part::Serials);
    fill(&rusqlite::Connection::open(&path).unwrap(), Part::Serials);
    let mut bytes = std::fs::read(path).unwrap();
    let at = bytes
        .windows(8)
        .position(|window| window == b"nnnnnnnn")
        .unwrap();
    bytes[at + 3] = 0xF8;
    let found = copy_for_fuzzing(&file(Part::Serials, Source::Alone, &bytes));
    assert!(matches!(found, Outcome::Copied(_)), "{found:?}");
}

/// A header that SQLite refuses at the attach with a plain error is a damaged file, as for the
/// copy of a part: a text encoding of UTF-16 (the bytes 56 to 59) and a schema format past 4 (the
/// bytes 44 to 47).
#[test]
fn a_header_that_sqlite_refuses_at_the_attach_is_a_damaged_file() {
    let dir = tempfile::tempdir().unwrap();
    let valid = std::fs::read(alone(dir.path(), Part::RecordTimes)).unwrap();
    for (name, at, value) in [("encoding", 56, 2u8), ("format", 44, 5)] {
        let mut bytes = valid.clone();
        bytes[at..at + 4].copy_from_slice(&[0, 0, 0, value]);
        let path = dir.path().join(format!("{name}.sqlite"));
        std::fs::write(&path, &bytes).unwrap();
        let connection =
            sqlite_base::part::make(&dir.path().join(format!("{name}-new.sqlite"))).unwrap();
        let refused = crate::part_copy::attach(&connection, &path, "source");
        assert!(
            matches!(refused, Err(sqlite_base::StoreError::NotADatabase { .. })),
            "{name}: {refused:?}"
        );
        let found = copy_for_fuzzing(&file(Part::RecordTimes, Source::Alone, &bytes));
        assert_eq!(found, Outcome::NoSource, "{name}");
    }
}

/// A schema text that is not UTF-8 is damage of the source, not a failure of the copy: the part
/// does not read. The fuzz target found it, and its input is the regression. Break: leave
/// `Utf8Error` out of the errors that mean damage, and the copy fails, which no rule of a loss
/// answers.
#[test]
fn a_schema_text_that_is_not_utf8_is_a_part_that_does_not_read() {
    let path = directory("regressions").join("a-schema-text-of-invalid-utf8");
    let found = copy_for_fuzzing(&std::fs::read(path).unwrap());
    assert_eq!(found, Outcome::Refused);
}

/// A file of the part `auth` that ends inside a page in the middle of an overflow chain, which its
/// header still counts, is damage of the source, not a failure of the copy: SQLite reads that page
/// directly, finds the end of the file, and gives `SQLITE_IOERR_SHORT_READ`, which it words as an
/// error of the disk. The nightly fuzz run found it, and its input is the regression. Break: leave
/// that code a failure of the copy.
#[test]
fn a_file_cut_inside_an_overflow_chain_is_a_part_that_does_not_read() {
    let path = directory("regressions").join("a-cut-file-whose-overflow-chain-ends-past-its-end");
    let found = copy_for_fuzzing(&std::fs::read(path).unwrap());
    assert_eq!(found, Outcome::Refused);
}

/// The valid file of the part `query_log` with a row in each table is copied whole through the
/// check of its rows, and a record whose name of who asked is not text is refused by it. Break: no
/// check of the rows for the part, and the second is copied.
#[test]
fn the_part_of_the_query_log_is_copied_through_its_check() {
    let dir = tempfile::tempdir().unwrap();
    let path = alone(dir.path(), Part::QueryLog);
    fill(&rusqlite::Connection::open(&path).unwrap(), Part::QueryLog);
    let bytes = std::fs::read(&path).unwrap();
    let found = copy_for_fuzzing(&file(Part::QueryLog, Source::Alone, &bytes));
    assert!(
        matches!(found, Outcome::Copied(copied) if copied.rows == 3),
        "{found:?}"
    );
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute(
            "UPDATE query_log_redactions SET who = CAST(x'c328ff' AS TEXT)",
            [],
        )
        .unwrap();
    let bytes = std::fs::read(&path).unwrap();
    let found = copy_for_fuzzing(&file(Part::QueryLog, Source::Alone, &bytes));
    assert_eq!(found, Outcome::Refused);
}

/// Every seed and every regression of the target runs through the checks of the target. The seeds
/// include a source that is copied and sources that are refused.
#[test]
fn every_seed_and_regression_of_the_copy_holds() {
    let (mut copied, mut refused) = (0, 0);
    for name in ["seeds", "regressions"] {
        let Ok(entries) = std::fs::read_dir(directory(name)) else {
            assert_eq!(name, "regressions", "no seeds");
            continue;
        };
        for entry in entries {
            let path = entry.unwrap().path();
            match copy_for_fuzzing(&std::fs::read(&path).unwrap()) {
                Outcome::Copied(_) => copied += 1,
                Outcome::Refused => refused += 1,
                Outcome::NoSource => {}
            }
        }
    }
    assert!(
        copied >= 5 && refused >= 4,
        "{copied} copied, {refused} refused"
    );
}
