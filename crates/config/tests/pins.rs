//! Values that a change of the types of a revision or a time could alter with no failing build:
//! the identifiers of commands, the bytes and the identity of a generation record, and the checksum
//! of the frame of a thaw. Each is held to a literal that the code wrote before the types changed.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;
use tadoru_core::Revision;

use config::generation::{JournalMark, Scope, ZoneMarks};
use config::{
    Against, ConfigGeneration, FileEntry, Payload, RecordTag, command_id, command_id_against,
    command_id_salted,
};
use dns_proto::Serial;

/// The one payload of the identifiers below.
fn payload() -> Payload {
    Payload::Set {
        path: PathBuf::from("server.toml"),
        setting: String::from("max_retries"),
        value: String::from("4"),
    }
}

/// The identifier of a change at a revision hashes the eight bytes of the revision, little end
/// first, before the payload. Break: the bytes in the other order.
#[test]
fn the_identifier_of_a_change_at_a_revision_is_the_same() {
    assert_eq!(
        command_id("file", &payload(), Revision::new(12)).as_str(),
        "file:a24dc05d3150c0c60014ee18"
    );
}

/// The identifier of a rollback hashes the revision that it goes back to.
#[test]
fn the_identifier_of_a_rollback_is_the_same() {
    assert_eq!(
        command_id(
            "api",
            &Payload::Rollback {
                to: Revision::new(7)
            },
            Revision::new(12)
        )
        .as_str(),
        "api:f8b9536023fdc42010a2d0fa"
    );
}

/// The identifier of a change against tags hashes the revision of each tag.
#[test]
fn the_identifier_of_a_change_against_tags_is_the_same() {
    let against = Against {
        tags: vec![
            RecordTag::of(Revision::new(12), &[0x5a; 32]),
            RecordTag::of(Revision::new(13), &[0xa5; 32]),
        ],
        said: String::from("\"12.5a5a\""),
        named_strong: false,
    };
    assert_eq!(
        command_id_against("api", &payload(), &against).as_str(),
        "api:f88a24115e9d8ca60052914a"
    );
}

/// The command line with the server stopped puts a salt of its run where a revision goes, and
/// gets the same identifier from the same eight bytes.
#[test]
fn the_identifier_of_a_salted_change_is_the_same() {
    assert_eq!(
        command_id_salted("cli", &payload(), 0x0123_4567_89ab_cdef).as_str(),
        "cli:ff74e9cd220a9b7bc580a59f"
    );
}

/// The thaw of one zone, with every field set.
fn thaw() -> config::generation::ThawRecord {
    config::generation::ThawRecord {
        zone: String::from("example-test"),
        sequence: 5,
        serial_before: Serial::new(2_024_010_100),
        serial_after: Serial::new(2_024_010_101),
        time: 1_700_000_000,
        command: [0x11; 16],
        bumped_from: None,
    }
}

/// A record of revision 12 with a parent, a file, a deletion, the marks of a journal and a thaw.
fn record(nonce: Option<[u8; 16]>) -> ConfigGeneration {
    let mark = |sequence, byte| JournalMark {
        journal: [0x22; 16],
        sequence,
        checksum: [byte; 32],
    };
    ConfigGeneration {
        revision: Revision::new(12),
        parent_revision: Some(Revision::new(11)),
        manifest: vec![FileEntry {
            path: PathBuf::from("server.toml"),
            bytes: 42,
            digest: [0x33; 32],
            scope: Scope::Shared,
        }],
        deletions: vec![PathBuf::from("zones/old-test/zone.toml")],
        journals: vec![ZoneMarks {
            zone: String::from("example-test"),
            base: mark(3, 0x44),
            head: mark(4, 0x55),
        }],
        unmarked: Vec::new(),
        thaws: vec![thaw()],
        moves: Vec::new(),
        catalogs: config::generation::Catalogs::default(),
        nonce,
    }
}

/// The bytes of a record with no nonce, as the ledger keeps them.
const STORED: &str = r#"revision = 12
parent_revision = 11
deletions = ["zones/old-test/zone.toml"]

[[manifest]]
path = "server.toml"
bytes = 42
digest = [51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51]
scope = "shared"

[[journals]]
zone = "example-test"

[journals.base]
journal = [34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34]
sequence = 3
checksum = [68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68]

[journals.head]
journal = [34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34]
sequence = 4
checksum = [85, 85, 85, 85, 85, 85, 85, 85, 85, 85, 85, 85, 85, 85, 85, 85, 85, 85, 85, 85, 85, 85, 85, 85, 85, 85, 85, 85, 85, 85, 85, 85]

[[thaws]]
zone = "example-test"
sequence = 5
serial_before = 2024010100
serial_after = 2024010101
time = 1700000000
command = [17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17]
"#;

/// A record with no nonce writes the same bytes, and those bytes read back as the same record.
/// Its identity is the digest of those bytes. Break: a revision written as text.
#[test]
fn a_record_with_no_nonce_writes_and_names_the_same() {
    let record = record(None);
    let bytes = record.to_bytes().unwrap();
    assert_eq!(String::from_utf8(bytes.clone()).unwrap(), STORED);
    assert_eq!(
        ConfigGeneration::from_bytes(STORED.as_bytes()).unwrap(),
        record
    );
    assert_eq!(
        hex(&record.identity(&bytes)),
        "468fde6e814d2b6246295851d91f60bfe02a5cf4f03f506756354443dba2e950"
    );
}

/// A record with a nonce is named by its nonce.
#[test]
fn a_record_with_a_nonce_names_the_same() {
    let record = record(Some([0x66; 16]));
    let bytes = record.to_bytes().unwrap();
    assert_eq!(ConfigGeneration::from_bytes(&bytes).unwrap(), record);
    assert_eq!(
        hex(&record.identity(&bytes)),
        "251a605fa94dbcf44fa88b3d94e0cbef5498a9d6bbd1b4cd3b3bb7404558da77"
    );
}

/// The mark of a thaw holds the checksum of its frame, which holds the time of the thaw.
#[test]
fn the_checksum_of_the_frame_of_a_thaw_is_the_same() {
    let mark = thaw().mark([0x22; 16]).unwrap();
    assert_eq!(mark.sequence, 5);
    assert_eq!(
        hex(&mark.checksum),
        "e672b216efe796afd0fbef7bfa383d55339b71089595795bff5b6de0cc6cbd29"
    );
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
