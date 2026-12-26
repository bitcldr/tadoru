use std::path::{Path, PathBuf};
use std::sync::Arc;
use tadoru_core::Revision;
use tadoru_core::UnixSeconds;

use dns_proto::Serial;

use super::super::tests::{id, manager};
use super::super::{Command, Payload};
use super::{SerialNote, Step, next_inside, step, step_with_row};
use settings::live::Live;

/// The records of `static-test` at serial `serial`, with `extra` lines after them.
fn records_at(serial: u32, extra: &str) -> String {
    format!(
        "$TTL 300\n\
         @  IN SOA ns.static.test. admin.static.test. ( {serial} 3600 600 604800 300 )\n\
         @  IN NS  ns.static.test.\n\
         ns IN A   192.0.2.1\n{extra}"
    )
}

/// The serial scheme of a generation is read beside a named forwarder, whose route is the
/// set's to judge. Break: read the
/// `server.toml` with `Server::validate`, whose direct routes refuse the named entry.
#[test]
fn the_scheme_reads_beside_a_named_forwarder() {
    for forwarders in ["", "forwarders = [\"tls://dns.example\"]\n"] {
        let text = format!("{forwarders}[zones]\nserial = \"date\"\n");
        let mut files = crate::generation::FileSet::new();
        files.insert(
            PathBuf::from("server.toml"),
            (text.into_bytes(), crate::generation::Scope::Shared),
        );
        assert_eq!(
            super::scheme_of(Path::new("/c"), &files),
            Some(zone::SerialScheme::Date),
            "{forwarders}"
        );
    }
}

fn zone_file(name: &str) -> PathBuf {
    PathBuf::from(format!("zones/static-test/{name}"))
}

fn submit(manager: &super::ConfigManager, name: &str, payload: Payload, now: i64) -> u64 {
    (manager
        .submit(
            Command {
                id: id(name),
                origin: tadoru_core::ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload,
            },
            UnixSeconds::new(now),
        )
        .unwrap()
        .revision)
        .value()
}

const OLD: &str = "; kept by hand\nold IN A 192.0.2.7\n";
const NEW: &str = "; kept by hand\nold IN A 192.0.2.7\nnew IN A 192.0.2.8\n";
const SPLIT: &str = "$INCLUDE hosts.zone\n";
const META: &str = "name = \"static.test\"\nkind = \"primary\"\nserial = \"increment\"\n";

/// A zone with no update policy and `meta` for its `zone.toml`, at the serial `first` with
/// `old` as revision `made`, then at `later` with `then`. An `$INCLUDE` line reads `hosts.zone`.
/// Gives the two revisions.
fn two_revisions(
    manager: &super::ConfigManager,
    meta: &str,
    (first, old): (u32, &str),
    (later, then): (u32, &str),
) -> (u64, u64) {
    let file = |name: &str, content: String| Payload::CreateFile {
        path: zone_file(name),
        content,
    };
    let made = submit(
        manager,
        "made",
        Payload::Batch(vec![
            file("zone.toml", meta.into()),
            file("records.zone", records_at(first, old)),
            file("hosts.zone", "host IN A 192.0.2.9\n".into()),
        ]),
        200,
    );
    let edited = Payload::ReplaceFile {
        path: zone_file("records.zone"),
        content: records_at(later, then),
    };
    (made, submit(manager, "edited", edited, 210))
}

/// The text of the file `name` of `static-test` in revision `revision`.
fn file_of(manager: &super::ConfigManager, revision: u64, name: &str) -> String {
    String::from_utf8(
        manager.files_of(Revision::new(revision)).unwrap()[&zone_file(name)]
            .0
            .clone(),
    )
    .unwrap()
}

/// A zone made a secondary and rolled back to its primary at 3000000000, with no row of the
/// witness, keeps 3000000000 and gives no note: the secondary holds no copy, so it serves no
/// serial that the rollback must move past. Break: the serials that the zone serves now read
/// from the SOA of each, which takes the stand-in 0 of the secondary, ahead of 3000000000.
#[test]
fn a_rollback_from_a_secondary_keeps_the_serial_of_its_files() {
    let (_dir, manager) = manager();
    let file = |name: &str, content: String| Payload::CreateFile {
        path: zone_file(name),
        content,
    };
    let made = submit(
        &manager,
        "made",
        Payload::Batch(vec![
            file("zone.toml", META.into()),
            file("records.zone", records_at(3_000_000_000, OLD)),
        ]),
        200,
    );
    let secondary = Payload::Batch(vec![
        Payload::ReplaceFile {
            path: zone_file("zone.toml"),
            content: String::from(
                "name = \"static.test\"\nkind = \"secondary\"\nprimaries = [\"192.0.2.53\"]\n",
            ),
        },
        Payload::DeleteFile {
            path: zone_file("records.zone"),
        },
    ]);
    submit(&manager, "secondary", secondary, 210);
    assert_eq!(notes_of(&manager, made, 300), []);
    assert_eq!(rolled_back(&manager, made), records_at(3_000_000_000, OLD));
}

/// A rollback to a revision where the zone is a secondary with no copy, over its primary at
/// 500, gives no note and writes it no `records.zone`: the secondary holds no serial to put
/// back. Break: the skip of a target with no SOA of its own taken out, which judges its
/// stand-in 0 behind 500 and notes a serial that it cannot write.
#[test]
fn a_rollback_to_a_secondary_notes_no_serial() {
    let (_dir, manager) = manager();
    let made = submit(
        &manager,
        "made",
        Payload::CreateFile {
            path: zone_file("zone.toml"),
            content: String::from(
                "name = \"static.test\"\nkind = \"secondary\"\nprimaries = [\"192.0.2.53\"]\n",
            ),
        },
        200,
    );
    let primary = Payload::Batch(vec![
        Payload::ReplaceFile {
            path: zone_file("zone.toml"),
            content: META.into(),
        },
        Payload::CreateFile {
            path: zone_file("records.zone"),
            content: records_at(500, OLD),
        },
    ]);
    submit(&manager, "primary", primary, 210);
    assert_eq!(notes_of(&manager, made, 300), []);
    let back = submit(
        &manager,
        "back",
        Payload::Rollback {
            to: Revision::new(made),
        },
        300,
    );
    let files = manager.files_of(Revision::new(back)).unwrap();
    assert!(!files.contains_key(&zone_file("records.zone")));
}

/// The notes that a rollback logs, of a rollback of `manager` to `to` at the time `now`, as it would make them.
fn notes_of(manager: &super::ConfigManager, to: u64, now: i64) -> Vec<SerialNote> {
    let current = manager.generations.current().unwrap();
    let files = manager.files_of(Revision::new(to)).unwrap();
    manager
        .rollback_serials(files, current.map(Revision::value), now)
        .1
        .into_iter()
        .filter(|note| !matches!(note, SerialNote::Moved { .. }))
        .collect()
}

/// A rollback of `manager` to `to` at 300, and the `records.zone` that it writes.
fn rolled_back(manager: &super::ConfigManager, to: u64) -> String {
    let back = submit(
        manager,
        "back",
        Payload::Rollback {
            to: Revision::new(to),
        },
        300,
    );
    file_of(manager, back, "records.zone")
}

/// A rollback to files at serial 7 of a zone that serves 500 moves the serial to the one after
/// 500 by the scheme of the zone, and keeps the rest of the text byte for byte, though a file
/// of the running revision is damaged: the files of the zone are read one by one against the
/// record. Review of the record route found the serial going back, and review found the files
/// of the running revision read with no check.
#[test]
fn a_rollback_moves_the_serial_forward_from_the_served_one() {
    let (_dir, manager) = manager();
    let (made, edited) = two_revisions(&manager, META, (7, OLD), (500, NEW));
    std::fs::write(
        manager
            .generations
            .directory(Revision::new(edited))
            .join("server.toml"),
        "# not what was recorded\n",
    )
    .unwrap();
    assert_eq!(rolled_back(&manager, made), records_at(501, OLD));
}

/// The scheme of the zone gives the serial: under `date`, the date of the rollback, which is
/// ahead of 500.
#[test]
fn a_rollback_moves_the_serial_by_the_scheme_of_the_zone() {
    let (_dir, manager) = manager();
    let meta = META.replace("increment", "date");
    let (made, _) = two_revisions(&manager, &meta, (7, OLD), (500, NEW));
    let at = 1_792_454_400; // 2026-10-20 00:00:00 UTC
    let back = submit(
        &manager,
        "back",
        Payload::Rollback {
            to: Revision::new(made),
        },
        at,
    );
    assert_eq!(
        file_of(&manager, back, "records.zone"),
        records_at(2_026_102_000, OLD)
    );
}

/// A rollback to files whose serial is ahead of the served one keeps it as written.
#[test]
fn a_rollback_to_a_serial_ahead_keeps_it() {
    let (_dir, manager) = manager();
    let (made, _) = two_revisions(&manager, META, (7, OLD), (5, NEW));
    assert_eq!(rolled_back(&manager, made), records_at(7, OLD));
}

/// Serial 0 is a serial like any other: a zone that serves 0, after a wrap, and that a rollback
/// puts back at 4294967295, which is behind 0, moves to 1. Review found 0 read as no serial.
#[test]
fn a_rollback_moves_past_a_served_serial_of_zero() {
    let (_dir, manager) = manager();
    let (made, _) = two_revisions(&manager, META, (u32::MAX, OLD), (0, NEW));
    assert_eq!(rolled_back(&manager, made), records_at(1, OLD));
}

/// The serial that the live snapshot serves counts, whatever revision it serves: a server that
/// serves the zone at 520 under an older revision, as after a hook of a commit failed, while
/// the files of the revision that runs say 500, goes past 520. Review found a snapshot of
/// another revision passed over.
#[test]
fn a_rollback_moves_past_the_serial_that_the_server_serves() {
    let (_dir, manager) = manager();
    let live = Arc::new(Live::starting());
    let manager = manager.with_live(Arc::clone(&live));
    let (made, at_520) = two_revisions(&manager, META, (7, OLD), (520, NEW));
    let at_500 = Payload::ReplaceFile {
        path: zone_file("records.zone"),
        content: records_at(500, OLD),
    };
    submit(&manager, "at-500", at_500, 220);
    let unserved = manager.snapshot_of(Revision::new(at_520)).unwrap();
    let mut snapshot = (*live.snapshot()).clone();
    snapshot.revision = Revision::new(at_520);
    snapshot.zones =
        Arc::new(settings::zones::check(&manager.roots.config.path, unserved.zones).unwrap());
    live.publish(snapshot);
    assert_eq!(rolled_back(&manager, made), records_at(521, OLD));
}

/// A zone that the running revision lists as unmarked gives no serial of its journal, as a
/// journal that it does not mark gives none. A journal of a zone whose `zone.toml` does not
/// read is of no known zone, and gives none either. Review found the list untested.
#[cfg(debug_assertions)]
#[test]
fn a_journal_of_an_unmarked_or_unknown_zone_holds_no_serial() {
    let (_dir, manager, made, at_files, head) = three_updates();
    assert_eq!(serial_back(&manager, made), head.wrapping_add(1), "marked");
    let running = manager.generations.current().unwrap().unwrap();
    let mut record = manager.recorded_generation(running).unwrap().unwrap();
    record.unmarked.push(example().as_str().to_string());
    let unmarked = (
        record.to_bytes().unwrap(),
        i64::try_from(running.value()).unwrap(),
    );
    let sql = "UPDATE commands SET generation = ?1 WHERE revision = ?2";
    manager
        .control
        .lock_for_tests()
        .execute(sql, unmarked)
        .unwrap();
    assert_eq!(serial_back(&manager, made), at_files, "unmarked");

    let (_dir, manager, made, at_files, _) = three_updates();
    let running = manager.generations.current().unwrap().unwrap();
    let directory = manager.generations.directory(running);
    for name in ["zone.toml", "records.zone"] {
        let path = directory.join("zones/example-test").join(name);
        std::fs::remove_file(&path).unwrap();
        std::fs::write(path, "not what was recorded\n").unwrap();
    }
    assert_eq!(serial_back(&manager, made), at_files, "no apex");
}

/// A rollback to the served serial with other records moves the serial, because a secondary
/// that holds the served serial keeps its records. With the same records, the serial stays.
/// Review found it kept with other records, with no warning.
#[test]
fn a_rollback_to_the_served_serial_moves_it_where_the_records_differ() {
    let (_dir, other) = manager();
    let (made, _) = two_revisions(&other, META, (7, OLD), (7, NEW));
    assert_eq!(rolled_back(&other, made), records_at(8, OLD));
    let (_dir, same) = manager();
    let comment = "; edited by hand\nold IN A 192.0.2.7\n";
    let (made, _) = two_revisions(&same, META, (7, OLD), (7, comment));
    assert_eq!(notes_of(&same, made, 300), []);
    assert_eq!(rolled_back(&same, made), records_at(7, OLD));
}

/// A rollback to a `records.zone` that ends in a backslash that escapes nothing, which a first
/// boot adopted, is taken. Where its serial moves, the text cannot take the serial in place, so
/// the rollback writes the export of the zone: the backslash goes, the records stay, and the
/// note of the rollback says why without naming `$INCLUDE` alone.
#[test]
fn a_rollback_writes_a_text_that_ends_in_a_lone_backslash_whole() {
    let (_dir, manager) = manager();
    let root = manager.roots.config.path.join("zones/static-test");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("zone.toml"), META).unwrap();
    let ended = records_at(7, "note IN TXT a\\");
    std::fs::write(root.join("records.zone"), &ended).unwrap();
    assert_eq!(
        manager.adopt(UnixSeconds::new(100)).unwrap(),
        Some(Revision::new(1)),
        "a first boot takes it"
    );
    let edited = Payload::ReplaceFile {
        path: zone_file("records.zone"),
        content: records_at(500, "note IN TXT a\n"),
    };
    submit(&manager, "edited", edited, 210);
    let zone = zone::ZoneId::new("static-test").unwrap();
    assert_eq!(
        notes_of(&manager, 1, 300),
        [SerialNote::Whole {
            zone: zone.clone(),
            serial: dns_proto::Serial::new(501)
        }]
    );
    let back = submit(
        &manager,
        "back",
        Payload::Rollback {
            to: Revision::new(1),
        },
        300,
    );
    let written = file_of(&manager, back, "records.zone");
    assert_eq!(
        zone::Zone::check_new_text(&zone, "records.zone", &written),
        Ok(())
    );
    let (restored, before) = (
        manager.snapshot_of(Revision::new(back)).unwrap(),
        manager.snapshot_of(Revision::new(1)).unwrap(),
    );
    let (restored, before) = (
        restored.zones.iter().next().unwrap(),
        before.zones.iter().next().unwrap(),
    );
    assert_eq!(restored.soa().serial, 501);
    assert_eq!(restored.records(), before.records());
    assert!(restored.warnings().is_empty(), "{:?}", restored.warnings());
    assert!(!before.warnings().is_empty(), "the revision put back warns");
}

/// A rollback to a `records.zone` with a backslash right before a CRLF line end, which a first
/// boot adopted, is taken. Where its serial moves, the text takes the serial in place and the
/// backslash is written as `\013`, so the comment, the layout and the records stay, with the CR
/// in the word, and the zone warns no more. No note says that it was written whole.
#[test]
fn a_rollback_writes_a_backslash_before_a_crlf_line_end_as_a_decimal_escape() {
    let (_dir, manager) = manager();
    let root = manager.roots.config.path.join("zones/static-test");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("zone.toml"), META).unwrap();
    let escaped = records_at(7, "; kept by hand\nnote IN TXT a\\\r\n");
    std::fs::write(root.join("records.zone"), &escaped).unwrap();
    assert_eq!(
        manager.adopt(UnixSeconds::new(100)).unwrap(),
        Some(Revision::new(1)),
        "a first boot takes it"
    );
    let edited = Payload::ReplaceFile {
        path: zone_file("records.zone"),
        content: records_at(500, "; kept by hand\nnote IN TXT a\\013\n"),
    };
    submit(&manager, "edited", edited, 210);
    assert_eq!(notes_of(&manager, 1, 300), []);
    let back = submit(
        &manager,
        "back",
        Payload::Rollback {
            to: Revision::new(1),
        },
        300,
    );
    assert_eq!(
        file_of(&manager, back, "records.zone"),
        records_at(501, "; kept by hand\nnote IN TXT a\\013\r\n")
    );
    let (restored, before) = (
        manager.snapshot_of(Revision::new(back)).unwrap(),
        manager.snapshot_of(Revision::new(1)).unwrap(),
    );
    let (restored, before) = (
        restored.zones.iter().next().unwrap(),
        before.zones.iter().next().unwrap(),
    );
    assert_eq!(restored.soa().serial, 501);
    assert_eq!(restored.records(), before.records());
    assert!(restored.warnings().is_empty(), "{:?}", restored.warnings());
    assert!(!before.warnings().is_empty(), "the revision put back warns");
}

/// A zone whose `records.zone` an `$INCLUDE` line splits takes the export of the zone with the
/// serial moved, and a warning. At the served serial with the same records, it is written as it
/// is. Review found such a rollback refused, though a rollback is the way out of a bad
/// revision.
#[test]
fn a_rollback_of_a_split_zone_writes_it_whole() {
    let (_dir, manager) = manager();
    let (made, _) = two_revisions(&manager, META, (7, SPLIT), (500, SPLIT));
    let zone = zone::ZoneId::new("static-test").unwrap();
    assert_eq!(
        notes_of(&manager, made, 300),
        [SerialNote::Whole {
            zone: zone.clone(),
            serial: dns_proto::Serial::new(501)
        }]
    );
    // An export past the bound of one file is not written, and the serial stays. Review found
    // the export of a zone that its includes split taking the set past its bounds.
    let current = manager.generations.current().unwrap();
    let (moved, ..) = manager.rollback_serials(
        manager.files_of(Revision::new(made)).unwrap(),
        current.map(Revision::value),
        300,
    );
    let export = u64::try_from(moved[&zone_file("records.zone")].0.len()).unwrap();
    super::LOWERED.with(|lowered| lowered.set(Some((export - 1, u64::MAX))));
    let notes = notes_of(&manager, made, 300);
    super::LOWERED.with(|lowered| lowered.set(None));
    let unwritten = SerialNote::Unwritten {
        zone,
        serial: dns_proto::Serial::new(7),
        next: dns_proto::Serial::new(501),
    };
    assert_eq!(notes, [unwritten]);
    let back = submit(
        &manager,
        "back",
        Payload::Rollback {
            to: Revision::new(made),
        },
        300,
    );
    assert!(!file_of(&manager, back, "records.zone").contains("$INCLUDE"));
    let (restored, before) = (
        manager.snapshot_of(Revision::new(back)).unwrap(),
        manager.snapshot_of(Revision::new(made)).unwrap(),
    );
    let (restored, before) = (
        restored.zones.iter().next().unwrap(),
        before.zones.iter().next().unwrap(),
    );
    assert_eq!(restored.soa().serial, 501);
    assert_eq!(restored.records(), before.records());

    let (_dir, same) = super::super::tests::manager();
    let comment = format!("; edited by hand\n{SPLIT}");
    let (made, _) = two_revisions(&same, META, (7, SPLIT), (7, &comment));
    assert_eq!(notes_of(&same, made, 300), []);
    assert_eq!(rolled_back(&same, made), records_at(7, SPLIT));
}

/// A zone whose apex changed under its id since the revision put back keeps its serial, with a
/// warning: nothing holds what the old apex served. Review found the serial of the new apex
/// compared with it.
#[test]
fn a_rollback_over_another_apex_keeps_the_serial() {
    let (_dir, manager) = manager();
    let (made, _) = two_revisions(&manager, META, (7, OLD), (5, NEW));
    let renamed = Payload::Batch(vec![
        Payload::ReplaceFile {
            path: zone_file("zone.toml"),
            content: META.replace("static.test", "other.test"),
        },
        Payload::ReplaceFile {
            path: zone_file("records.zone"),
            content: records_at(500, "").replace("static.test", "other.test"),
        },
    ]);
    submit(&manager, "renamed", renamed, 220);
    let zone = zone::ZoneId::new("static-test").unwrap();
    assert_eq!(
        notes_of(&manager, made, 300),
        [SerialNote::OtherApex {
            zone,
            serial: dns_proto::Serial::new(7)
        }]
    );
    assert_eq!(rolled_back(&manager, made), records_at(7, OLD));
}

/// The apex comes from the `zone.toml` of the running revision on its own, so a damaged
/// `records.zone` there still shows an apex that changed. Review found it read as the apex of
/// the target.
#[test]
fn a_rollback_over_another_apex_with_damaged_records_keeps_the_serial() {
    let (_dir, manager) = manager();
    let (made, _) = two_revisions(&manager, META, (7, OLD), (5, NEW));
    let renamed = Payload::Batch(vec![
        Payload::ReplaceFile {
            path: zone_file("zone.toml"),
            content: META.replace("static.test", "other.test"),
        },
        Payload::ReplaceFile {
            path: zone_file("records.zone"),
            content: records_at(500, "").replace("static.test", "other.test"),
        },
    ]);
    let running = submit(&manager, "renamed", renamed, 220);
    let records = manager
        .generations
        .directory(Revision::new(running))
        .join(zone_file("records.zone"));
    // A new file, rather than new bytes in the file that a generation can share as a link.
    std::fs::remove_file(&records).unwrap();
    std::fs::write(records, "not what was recorded\n").unwrap();
    let zone = zone::ZoneId::new("static-test").unwrap();
    assert_eq!(
        notes_of(&manager, made, 300),
        [SerialNote::OtherApex {
            zone,
            serial: dns_proto::Serial::new(7)
        }]
    );
}

/// A stopped zone keeps the SOA of its files, and its serial counts: a server that holds the
/// zone stopped at 520, while the files of the revision that runs say 500, goes past 520.
/// Review found a stopped zone read as no serial.
#[test]
fn a_rollback_moves_past_the_serial_of_a_stopped_zone() {
    let (_dir, manager) = manager();
    let live = Arc::new(Live::starting());
    let manager = manager.with_live(Arc::clone(&live));
    let (made, at_520) = two_revisions(&manager, META, (7, OLD), (520, NEW));
    let at_500 = Payload::ReplaceFile {
        path: zone_file("records.zone"),
        content: records_at(500, OLD),
    };
    submit(&manager, "at-500", at_500, 220);
    let unserved = manager.snapshot_of(Revision::new(at_520)).unwrap();
    let zones = settings::zones::check(&manager.roots.config.path, unserved.zones).unwrap();
    let stop = (zone::ZoneId::new("static-test").unwrap(), "stopped".into());
    let mut snapshot = (*live.snapshot()).clone();
    snapshot.revision = Revision::new(at_520);
    snapshot.zones = Arc::new(zones.with_stopped(&[stop]));
    live.publish(snapshot);
    assert_eq!(rolled_back(&manager, made), records_at(521, OLD));
}

/// A dynamic zone after three updates past its files, a revision after them, and a manager
/// with no server, as after a stop. Gives the first revision, and the serials of the zone at
/// its files, 1, and at the head of its journal, 4.
fn three_updates() -> (tempfile::TempDir, super::ConfigManager, u64, u32, u32) {
    use crate::command::journal::updates::tests::{add, command, serving};
    let (dir, manager, _live) = serving();
    let made = manager.generations.current().unwrap().unwrap();
    for n in 0..3 {
        let update = command(&format!("u{n}"), add(&format!("h{n}"), 1));
        manager
            .zones()
            .submit_update(update, UnixSeconds::new(200 + n))
            .unwrap();
    }
    let note = Payload::CreateFile {
        path: PathBuf::from("notes/a.md"),
        content: "# a note\n".into(),
    };
    let running = submit(&manager, "note", note, 300);
    let at_files = example_serial(&manager, &manager.files_of(Revision::new(running)).unwrap());
    let record = manager
        .recorded_generation(Revision::new(running))
        .unwrap()
        .unwrap();
    let head = manager.marked_head(&record, &example()).expect("a journal");
    // The files are at serial 1 and each update moves the serial by one, so the head is the
    // serial after the third update, and not the serial before it.
    assert_eq!(
        (at_files, head),
        (1, dns_proto::Serial::new(4)),
        "the serial after the last whole frame"
    );
    drop(manager);
    let manager = super::ConfigManager::open(&super::super::tests::roots_of(&dir)).unwrap();
    manager.recover(UnixSeconds::new(310)).unwrap();
    (dir, manager, made.value(), at_files, head.value())
}

/// The head that a rollback reads of a journal, read held: a pipe, a link or a socket at the
/// journal gives no head, as a journal that does not read, and the read does not wait on the
/// pipe. The control: the journal back in its place gives its head.
/// Break run: `marked_head` reads the journal by its path, and the pipe waits past the
/// deadline.
#[test]
fn a_rollback_reads_no_head_from_a_journal_place_that_is_not_read() {
    use crate::command::journal::updates::tests::held_reads::{PLACES, put_at, within_deadline};
    let (dir, manager, _, _, head) = three_updates();
    let running = manager.generations.current().unwrap().unwrap();
    let record = manager.recorded_generation(running).unwrap().unwrap();
    let path = crate::command::journal::updates::tests::journal(&dir);
    let bytes = std::fs::read(&path).unwrap();
    let mut held = Some((manager, record));
    let mut read = || {
        let (manager, record) = held.take().unwrap();
        let (back, read) = within_deadline("the read of a rollback", move || {
            let read = manager.marked_head(&record, &example());
            ((manager, record), read.map(Serial::value))
        });
        held = Some(back);
        read
    };
    for place in PLACES {
        let _socket = put_at(&path, place, &bytes);
        assert_eq!(read(), None, "{place:?}");
    }
    std::fs::remove_file(&path).unwrap();
    std::fs::write(&path, &bytes).unwrap();
    assert_eq!(read(), Some(head));
}

fn example() -> zone::ZoneId {
    zone::ZoneId::new("example-test").unwrap()
}

/// The serial of `example-test` in `files`.
fn example_serial(manager: &super::ConfigManager, files: &crate::generation::FileSet) -> u32 {
    let root = &manager.roots.config.path;
    let parts = settings::zones::parts_in_set(root, files, &example()).unwrap();
    let zone = settings::zones::one(root, &example(), &parts).unwrap();
    zone.soa().serial.value()
}

/// The serial of `example-test` that a rollback of `manager` to `to` writes.
fn serial_back(manager: &super::ConfigManager, to: u64) -> u32 {
    let current = manager.generations.current().unwrap();
    let files = manager.files_of(Revision::new(to)).unwrap();
    example_serial(
        manager,
        &manager
            .rollback_serials(files, current.map(Revision::value), 400)
            .0,
    )
}

/// With no server, a dynamic zone is read at its files and at the head of its journal: after
/// three updates past the files, a rollback to the files of the zone moves the serial past the
/// head of the journal, not past the files alone.
#[test]
fn a_rollback_of_a_dynamic_zone_goes_past_the_head_of_its_journal() {
    let (_dir, manager, made, _, head) = three_updates();
    let back = submit(
        &manager,
        "back",
        Payload::Rollback {
            to: Revision::new(made),
        },
        400,
    );
    let restored = example_serial(&manager, &manager.files_of(Revision::new(back)).unwrap());
    assert_eq!(restored, head.wrapping_add(1));
}

/// A torn end of the journal hides no whole transaction before it, and neither does a damaged
/// file of the zone in the running revision: the serial goes past the last whole transaction.
/// Review found a journal that does not end whole read as no serial.
#[test]
fn a_torn_journal_still_gives_its_last_whole_transaction() {
    use crate::command::journal::updates::tests::journal;
    let (dir, manager, made, _, head) = three_updates();
    let mut bytes = std::fs::read(journal(&dir)).unwrap();
    bytes.extend_from_slice(&[0, 0, 1]);
    std::fs::write(journal(&dir), bytes).unwrap();
    let running = manager.generations.current().unwrap().unwrap();
    let records = Path::new("zones/example-test/records.zone");
    let records = manager.generations.directory(running).join(records);
    // A new file, rather than new bytes in the file that a generation can share as a link.
    std::fs::remove_file(&records).unwrap();
    std::fs::write(records, "not what was recorded\n").unwrap();
    assert_eq!(serial_back(&manager, made), head.wrapping_add(1));
}

/// A journal that the running revision does not mark holds no serial of the zone that runs,
/// such as the kept journal of a zone made again. The files alone count, and the files put
/// back hold the same records at the same serial, so the serial stays. Review found any
/// journal under the id counted.
#[cfg(debug_assertions)]
#[test]
fn a_journal_that_the_running_revision_does_not_mark_holds_no_serial() {
    let (_dir, manager, made, at_files, head) = three_updates();
    let running = manager.generations.current().unwrap().unwrap();
    let mut record = manager.recorded_generation(running).unwrap().unwrap();
    for marks in &mut record.journals {
        marks.head.journal = [7; 16];
    }
    let record = (
        record.to_bytes().unwrap(),
        i64::try_from(running.value()).unwrap(),
    );
    let sql = "UPDATE commands SET generation = ?1 WHERE revision = ?2";
    manager
        .control
        .lock_for_tests()
        .execute(sql, record)
        .unwrap();
    let restored = serial_back(&manager, made);
    assert_eq!(restored, at_files, "not past {head}");
}

/// A moved serial that would take a file past its bound, or the set past its bound, is not
/// written: the serial stays, with a warning, so the rollback is not refused. Review found
/// the bounds of the set not counted.
#[test]
fn a_rollback_keeps_a_serial_whose_text_does_not_fit() {
    let unwritten = |manager: &super::ConfigManager, made: u64, bounds: (u64, u64)| {
        super::LOWERED.with(|lowered| lowered.set(Some(bounds)));
        let notes = notes_of(manager, made, 300);
        super::LOWERED.with(|lowered| lowered.set(None));
        notes
    };
    let (_dir, manager) = manager();
    let (made, _) = two_revisions(&manager, META, (7, OLD), (500, NEW));
    let moved = u64::try_from(records_at(501, OLD).len()).unwrap();
    let total: u64 = manager
        .files_of(Revision::new(made))
        .unwrap()
        .values()
        .map(|(bytes, _)| bytes.len() as u64)
        .sum();
    let zone = zone::ZoneId::new("static-test").unwrap();
    let kept = [SerialNote::Unwritten {
        zone,
        serial: dns_proto::Serial::new(7),
        next: dns_proto::Serial::new(501),
    }];
    assert_eq!(unwritten(&manager, made, (moved - 1, u64::MAX)), kept);
    assert_eq!(unwritten(&manager, made, (u64::MAX, total)), kept);
    assert_eq!(unwritten(&manager, made, (moved, total + 2)), []);
}

/// A warning of a serial is in the log before the generation is active, so a crash after the
/// flip, which the recovery finishes with no warning, keeps it. Review found it logged after.
#[test]
fn a_crash_after_the_flip_keeps_the_warning_of_a_serial() {
    let (_dir, manager) = manager();
    let (made, _) = two_revisions(&manager, META, (7, SPLIT), (500, SPLIT));
    let logged = crate::testing::logged(|| {
        super::super::CRASH_BEFORE
            .with(|crash| crash.set(Some(super::super::CrashBefore::UnmovedWarning)));
        let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            submit(
                &manager,
                "back",
                Payload::Rollback {
                    to: Revision::new(made),
                },
                300,
            )
        }));
        super::super::CRASH_BEFORE.with(|crash| crash.set(None));
        assert!(crashed.is_err());
    });
    assert!(logged.contains("wrote its records.zone whole"), "{logged}");
}

/// The step at the edges of the order of RFC 1982, and the rule of each step on the draws of a
/// seeded generator: a serial that moves is ahead of every served serial, a serial that stays
/// is ahead of each or the served one with the same records, and no order means that no
/// served serial is ahead of the others or that the next one is not ahead of each.
#[test]
fn a_step_moves_ahead_of_every_served_serial() {
    let increment = |serial: Serial| serial.plus(1);
    assert_eq!(step(Serial::new(7), &[], || false, increment), Step::Keep);
    assert_eq!(
        step(Serial::new(7), &[Serial::new(500)], || false, increment),
        Step::Move(Serial::new(501))
    );
    assert_eq!(
        step(Serial::new(500), &[Serial::new(500)], || true, increment),
        Step::Keep
    );
    assert_eq!(
        step(Serial::new(500), &[Serial::new(500)], || false, increment),
        Step::Move(Serial::new(501))
    );
    assert_eq!(
        step(
            Serial::new(u32::MAX),
            &[Serial::new(0)],
            || false,
            increment
        ),
        Step::Move(Serial::new(1))
    );
    assert_eq!(
        step(
            Serial::new(5),
            &[Serial::new(500), Serial::new(520)],
            || false,
            increment
        ),
        Step::Move(Serial::new(521))
    );
    assert_eq!(
        step(
            Serial::new(5),
            &[Serial::new(0), Serial::new(1 << 31)],
            || false,
            increment
        ),
        Step::NoOrder
    );
    // The step from 2^31 - 1 lands at 2^31, which is no order with 0.
    let half = (1 << 31) - 1;
    assert_eq!(
        step(
            Serial::new(5),
            &[Serial::new(0), Serial::new(half)],
            || false,
            increment
        ),
        Step::NoOrder
    );
    let mut seed: u64 = 0x5eed_f00d_cafe_7a15;
    let mut draw = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let edges = [0, 1, half, 1 << 31, (1 << 31) + 1, u32::MAX];
        let low = u32::try_from(seed >> 32).unwrap();
        match seed % 4 {
            0 => edges[usize::try_from(low).unwrap() % edges.len()],
            1 => 500u32.wrapping_add(low % 64),
            _ => low,
        }
    };
    for round in 0..200_000 {
        let restored = Serial::new(draw());
        let served: Vec<Serial> = (0..round % 4).map(|_| Serial::new(draw())).collect();
        let same = round % 3 == 0;
        let jump = Serial::new(draw());
        let next = |last: Serial| match jump.value().is_multiple_of(2) && jump.is_ahead_of(last) {
            true => jump,
            false => last.plus(1),
        };
        let ahead_of_all = |serial: Serial| served.iter().all(|&one| serial.is_ahead_of(one));
        let last = served.iter().copied().find(|&one| {
            served
                .iter()
                .all(|&other| other == one || one.is_ahead_of(other))
        });
        match step(restored, &served, || same, next) {
            Step::Move(serial) => {
                assert!(ahead_of_all(serial), "{restored} {served:?} {serial}");
                assert!(!ahead_of_all(restored), "{restored} {served:?}");
            }
            Step::Keep => assert!(
                ahead_of_all(restored) || (same && last == Some(restored)),
                "{restored} {served:?}"
            ),
            Step::NoOrder => assert!(
                !ahead_of_all(restored) && last.is_none_or(|last| !ahead_of_all(next(last))),
                "{restored} {served:?}"
            ),
        }
    }
}

/// The step with the row of the serial witness, written by hand. A row ahead of every served
/// serial, or equal, leaves the serial put back to the gate. A served serial ahead of the row
/// is counted past, the row too. With no row, the step that a rollback took before the witness.
/// The fall back of a move to the serial after the last one where the scheme passes the bound
/// from F.
#[test]
fn a_step_with_the_row_counts_from_it() {
    let increment = |serial: Serial| serial.plus(1);
    assert_eq!(
        step_with_row(
            Serial::new(30),
            &[Serial::new(40), Serial::new(41)],
            Some(Serial::new(41)),
            || false,
            increment
        ),
        Step::Keep
    );
    assert_eq!(
        step_with_row(
            Serial::new(30),
            &[],
            Some(Serial::new(40)),
            || false,
            increment
        ),
        Step::Keep
    );
    assert_eq!(
        step_with_row(
            Serial::new(30),
            &[Serial::new(41)],
            Some(Serial::new(40)),
            || false,
            increment
        ),
        Step::Move(Serial::new(42))
    );
    assert_eq!(
        step_with_row(
            Serial::new(30),
            &[Serial::new(41)],
            None,
            || false,
            increment
        ),
        Step::Move(Serial::new(42))
    );
    assert_eq!(
        step_with_row(Serial::new(30), &[], None, || false, increment),
        Step::Keep
    );
    // A served serial 2^31 from the row: no order.
    assert_eq!(
        step_with_row(
            Serial::new(5),
            &[Serial::new(1000 + (1 << 31))],
            Some(Serial::new(1000)),
            || false,
            increment
        ),
        Step::NoOrder
    );
    // A served serial 2^31 - 1 ahead of the row: its next serial is no order with the row.
    assert_eq!(
        step_with_row(
            Serial::new(5),
            &[Serial::new(999 + (1 << 31))],
            Some(Serial::new(1000)),
            || false,
            increment
        ),
        Step::NoOrder
    );
    assert_eq!(
        next_inside(
            Serial::new(4_000_000_000),
            Serial::new(1000),
            Some((Serial::new(990), Serial::new(1000)))
        ),
        1001
    );
    assert_eq!(
        next_inside(
            Serial::new(1500),
            Serial::new(1000),
            Some((Serial::new(990), Serial::new(1000)))
        ),
        1500
    );
    assert_eq!(
        next_inside(Serial::new(4_000_000_000), Serial::new(1000), None),
        4_000_000_000
    );
}

/// Over a seeded sample: a serial that a step with the row moves to is ahead of each served
/// serial and of the row, and a row ahead of or equal to each served serial keeps the serial
/// put back for the gate.
#[test]
fn a_step_with_the_row_moves_ahead_of_it_and_of_every_served_serial() {
    let half = (1u32 << 31) - 1;
    let mut seed: u64 = 0x7a15_cafe_f00d_5eed;
    let mut draw = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let edges = [0, 1, half, 1 << 31, (1 << 31) + 1, u32::MAX];
        let low = u32::try_from(seed >> 32).unwrap();
        match seed % 4 {
            0 => edges[usize::try_from(low).unwrap() % edges.len()],
            1 => 500u32.wrapping_add(low % 64),
            _ => low,
        }
    };
    let mut moved = 0usize;
    for round in 0..200_000 {
        let restored = Serial::new(draw());
        let served: Vec<Serial> = (0..round % 4).map(|_| Serial::new(draw())).collect();
        let row = Serial::new(draw());
        let speaks = served.iter().all(|&one| one == row || row.is_ahead_of(one));
        match step_with_row(restored, &served, Some(row), || false, |last| last.plus(1)) {
            Step::Move(serial) => {
                assert!(!speaks, "{restored} {served:?} {row}");
                assert!(serial.is_ahead_of(row), "{restored} {served:?} {row}");
                assert!(
                    served.iter().all(|&one| serial.is_ahead_of(one)),
                    "{restored} {served:?} {row}"
                );
                moved += 1;
            }
            Step::Keep if speaks => {}
            Step::Keep => assert!(
                restored.is_ahead_of(row) && served.iter().all(|&one| restored.is_ahead_of(one)),
                "{restored} {served:?} {row}"
            ),
            Step::NoOrder => assert!(!speaks, "{restored} {served:?} {row}"),
        }
    }
    assert!(moved > 1_000, "{moved}");
}
