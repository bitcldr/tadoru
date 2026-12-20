//! The start reads a damaged anchor file through the real forms of the log of the binary.

use super::*;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// 2026-09-29, in whole seconds, so a time reads back as it was written.
fn today() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_790_640_000)
}

/// The start logs a damaged anchor file by its line through the real forms of the log, text
/// and JSON, and the value of the file stays out. The line of the damage
/// is there, so the capture reads it. Break: the message of the parser kept.
#[test]
fn a_damaged_anchor_file_is_logged_by_its_line_alone() {
    for format in [settings::LogFormat::Text, settings::LogFormat::Json] {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(anchors::FILE), "deleted = \"hunter2\"\n").unwrap();
        let said = crate::logging::logged_as(format, || {
            let opened = anchors::open(dir.path(), today());
            assert!(anchors::first_report(&opened).damaged);
        });
        assert!(said.contains("the trust anchor file is damaged"), "{said}");
        assert!(said.contains("line 1 does not read"), "{said}");
        assert!(!said.contains("hunter2"), "{format:?}: {said}");
    }
}
