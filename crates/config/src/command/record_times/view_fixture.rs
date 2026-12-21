//! A fixture of two zones for the tests of the times of the records.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use super::super::Payload;
use super::ConfigManager;
use crate::command::journal::updates::tests::{generation, serving};
use settings::live::Live;

/// `example.test` and a second zone, `other.test`, with the store open and judged, and a row of
/// the other zone, so that both have a point.
pub(super) fn two_zones() -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, manager, live) = serving();
    let create = |name: &str, content: &str| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/other-test/{name}")),
        content: content.into(),
    };
    let records = "$TTL 300\n@ IN SOA ns.other.test. admin.other.test. ( 1 3600 600 604800 300 )\n\
                   @ IN NS ns.other.test.\nns IN A 192.0.2.2\n";
    generation(
        &manager,
        "other",
        Payload::Batch(vec![
            create("zone.toml", "name = \"other.test\"\nkind = \"primary\"\n"),
            create("records.zone", records),
        ]),
        150,
    );
    manager.zones().start_record_times_as_a_start();
    (dir, manager, live)
}
