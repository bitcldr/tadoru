//! The times of aging over the journal commands: a cut, a cut of the cut chain, the crash points of
//! a cut, a rollback and a restore, each with a restart. The journal holds a carry and three
//! changes of times alone, which no writer of this build writes. So the test writes those into the
//! journal by hand, as `mended_four` writes its frames.

#[cfg(debug_assertions)]
use std::num::NonZeroU64;

#[cfg(debug_assertions)]
use dns_proto::Serial;

use super::*;
#[cfg(debug_assertions)]
use zone::journal::{Added, Addition};

/// `example.test` with `www` at 60 marked 2026-10-01T00:00:00Z and `web` marked 2026-10-02.
#[cfg(debug_assertions)]
const MARKED: &str = "$TTL 300\n\
     @   IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
     @   IN NS  ns.example.test.\n\
     ns  IN A   192.0.2.1\n\
     www 60 IN A 192.0.2.80 ;refreshed=2026-10-01T00:00:00Z\n\
     web IN A   192.0.2.81 ;refreshed=2026-10-02T00:00:00Z\n";

/// The same records, with `www` marked 2026-10-04 and `web` static.
#[cfg(debug_assertions)]
const OTHER_MARKS: &str = "$TTL 300\n\
     @   IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
     @   IN NS  ns.example.test.\n\
     ns  IN A   192.0.2.1\n\
     www 60 IN A 192.0.2.80 ;refreshed=2026-10-04T00:00:00Z\n\
     web IN A   192.0.2.81\n";

#[cfg(debug_assertions)]
const DAY_1: u64 = 1_790_812_800;
#[cfg(debug_assertions)]
const DAY_2: u64 = 1_790_899_200;
#[cfg(debug_assertions)]
const DAY_3: u64 = 1_790_985_600;
#[cfg(debug_assertions)]
const DAY_4: u64 = 1_791_072_000;

pub(super) fn files(name: &str, content: &str) -> Payload {
    Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/example-test/{name}")),
        content: content.into(),
    }
}

/// One record of an update section: `label.example.test` A 192.0.2.`last` in `class` at `ttl`.
#[cfg(debug_assertions)]
pub(super) fn address(label: &str, last: u8, class: u16, ttl: u32) -> Vec<u8> {
    let mut out = vec![u8::try_from(label.len()).unwrap()];
    out.extend_from_slice(label.as_bytes());
    out.extend_from_slice(b"\x07example\x04test\x00");
    out.extend_from_slice(&[0, 1]);
    out.extend_from_slice(&class.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&[0, 4, 192, 0, 2, last]);
    out
}

/// The update of `example.test` whose update section holds `records`.
#[cfg(debug_assertions)]
pub(super) fn update_of(records: &[Vec<u8>]) -> Update<'static> {
    let count = u8::try_from(records.len()).unwrap();
    let mut bytes = vec![0x12, 0x34, 0x28, 0x00, 0, 1, 0, 0, 0, count, 0, 0];
    bytes.extend_from_slice(b"\x07example\x04test\x00\x00\x06\x00\x01");
    for record in records {
        bytes.extend_from_slice(record);
    }
    Update::parse(&bytes).unwrap().into_owned()
}

/// A record of `example.test` at `label`, A 192.0.2.`last`, at `ttl`.
pub(super) fn host(label: &str, last: u8, ttl: u32) -> dns_proto::Record<'static> {
    dns_proto::Record::new(
        dns_proto::Name::from_text(&format!("{label}.example.test")).unwrap(),
        dns_proto::Class::IN,
        dns_proto::Ttl::new(ttl).unwrap(),
        dns_proto::RData::A([192, 0, 2, last].into()),
    )
}

/// The times of the zone that `live` serves: `label ttl time` for each timed record, sorted.
#[cfg(debug_assertions)]
fn times_in(live: &Live) -> Vec<String> {
    let snapshot = live.load();
    let zone = snapshot
        .zones
        .iter()
        .find(|zone| zone.id() == &example_test())
        .expect("the zone");
    let mut times: Vec<String> = zone
        .times()
        .into_iter()
        .map(|(record, time)| format!("{} {} {}", record.name, record.ttl.seconds(), time.get()))
        .collect();
    times.sort();
    times
}

/// The times after the first `frames` frames of [`timed_journal`], written out. Each frame changes
/// them, so a point that keeps one frame too many or too few shows.
#[cfg(debug_assertions)]
fn after(frames: u64) -> Vec<String> {
    let www = |ttl: u32, time: u64| format!("www.example.test. {ttl} {time}");
    let web = |time: u64| format!("web.example.test. 300 {time}");
    match frames {
        0 => vec![web(DAY_2), www(60, DAY_1)],
        1 => vec![web(DAY_2), www(60, DAY_3)],
        2 => vec![web(DAY_2), www(600, DAY_3)],
        3 => vec![web(DAY_4), www(600, DAY_3)],
        4 => vec![www(600, DAY_3)],
        _ => Vec::new(),
    }
}

/// A change of times alone at `sequence` and `serial` that gives `record` the time `refreshed`.
#[cfg(debug_assertions)]
fn alone(
    sequence: u64,
    serial: u32,
    record: dns_proto::Record<'static>,
    refreshed: Option<NonZeroU64>,
) -> Transaction {
    Transaction {
        kind: Kind::Change,
        sequence,
        serial_before: Serial::new(serial),
        serial_after: Serial::new(serial),
        time: 220,
        command: [u8::try_from(sequence).unwrap(); 16],
        removed: Vec::new(),
        added: vec![Added {
            record,
            refreshed,
            how: Addition::New,
        }],
        noted: Vec::new(),
    }
}

/// `frame` at `sequence`, moved from its serials to `before` and `after`, its SOA records too.
#[cfg(debug_assertions)]
pub(super) fn renumbered(
    frame: &Transaction,
    sequence: u64,
    (before, after): (u32, u32),
) -> Transaction {
    let mut frame = frame.clone();
    frame.sequence = sequence;
    for removed in &mut frame.removed {
        if let dns_proto::RData::Soa(soa) = &mut removed.record.rdata {
            soa.serial = Serial::new(before);
        }
    }
    for added in &mut frame.added {
        if let dns_proto::RData::Soa(soa) = &mut added.record.rdata {
            soa.serial = Serial::new(after);
        }
    }
    (frame.serial_before, frame.serial_after) = (Serial::new(before), Serial::new(after));
    frame
}

/// Write `frames` into the journal of `dir` in place of its frames, under the same header, and
/// mark it in the running revision from its header to the last frame. Where `damaged`, the head
/// mark holds another checksum. Gives the id of the journal.
#[cfg(debug_assertions)]
pub(super) fn rewrite(dir: &tempfile::TempDir, frames: &[Transaction], damaged: bool) -> [u8; 16] {
    let zones = dir.path().join("state").join(crate::ZONES_DIR);
    let (_, reading) = Journal::open(&zones, &example_test()).unwrap();
    std::fs::remove_file(journal(dir)).unwrap();
    let mut again = Journal::create(&zones, &reading.header).unwrap();
    let mut head = [0; 32];
    for transaction in frames {
        head = again.append(transaction).unwrap();
    }
    drop(again);
    if damaged {
        head = [9; 32];
    }
    let id = reading.header.id.octets();
    let last = frames.last().map_or(0, |frame| frame.sequence);
    set_marks(&stopped(dir), id, (0, [0; 32]), (last, head));
    id
}

/// The frames of the journal of `dir`.
#[cfg(debug_assertions)]
pub(super) fn frames_of(dir: &tempfile::TempDir) -> Vec<Transaction> {
    let zones = dir.path().join("state").join(crate::ZONES_DIR);
    let (_, reading) = Journal::open_reading(&zones, &example_test()).unwrap();
    reading
        .transactions
        .iter()
        .map(|(transaction, _)| transaction.clone())
        .collect()
}

/// A journal of five frames on the marked zone, each with an effect on the times:
///
/// 1. a change of times alone that sets the time of `www` to 2026-10-03;
/// 2. an update that gives `www` the lifetime 600, which carries that time, the one of the journal
///    and not the one of the file;
/// 3. a change of times alone that sets the time of `web` to 2026-10-04;
/// 4. an update that deletes `web`, and its time with it;
/// 5. a change of times alone that clears the time of `www`.
///
/// No writer of this build writes frames 1, 3 and 5, so updates of other names stand in their
/// places, and the test writes them in after. Frame 1 replays before the update of frame 2 runs,
/// so the writer of frame 2 reads the time of the journal. The ledger knows the five commands, and
/// the running revision marks the journal from its header to frame 5. Where `damaged`, the head
/// mark holds another checksum, so a start stops the zone for its journal and a cut can take
/// frames 0 to 4, as `mended_four` does. Gives the directory and the revision that put the marked
/// files in place.
#[cfg(debug_assertions)]
fn timed_journal(damaged: bool) -> (tempfile::TempDir, u64) {
    let (dir, manager) = manager();
    let live = Arc::new(Live::starting());
    let manager = manager.with_live(Arc::clone(&live));
    generation(
        &manager,
        "add-zone",
        Payload::Batch(vec![
            files("zone.toml", ZONE_META),
            files("records.zone", MARKED),
        ]),
        100,
    );
    let marked = manager.generations.current().unwrap().unwrap();
    manager
        .zones()
        .submit_update(command("u1", add("x", 9)), UnixSeconds::new(200))
        .unwrap();
    generation(&manager, "note-1", note_at("one"), 210);
    drop(manager);
    let first = alone(1, 1, host("www", 80, 60), NonZeroU64::new(DAY_3));
    rewrite(&dir, std::slice::from_ref(&first), false);

    let (manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert_eq!(times_in(&live), after(1), "frame 1 before the update");
    let new_lifetime = update_of(&[address("www", 80, 254, 0), address("www", 80, 1, 600)]);
    for (name, update) in [
        ("u2", new_lifetime),
        ("u3", add("y", 8)),
        ("u4", update_of(&[address("web", 81, 254, 0)])),
        ("u5", add("z", 7)),
    ] {
        manager
            .zones()
            .submit_update(command(name, update), UnixSeconds::new(230))
            .unwrap();
    }
    generation(&manager, "note-2", note_at("two"), 250);
    drop(manager);
    let real = frames_of(&dir);
    assert_eq!(
        real[1]
            .added
            .iter()
            .find(|added| added.record.ttl.seconds() == 600)
            .and_then(|added| added.refreshed),
        NonZeroU64::new(DAY_3),
        "the carry of frame 2 takes the time of the journal"
    );
    let frames = [
        first,
        real[1].clone(),
        alone(3, 2, host("web", 81, 300), NonZeroU64::new(DAY_4)),
        renumbered(&real[3], 4, (2, 3)),
        alone(5, 3, host("www", 80, 600), None),
    ];
    rewrite(&dir, &frames, damaged);
    (dir, marked.value())
}

/// A start replays the five frames and gives the times of the last. Break: drop the time change
/// of `Zone::onto`, and frames 1, 3 and 5 change nothing.
#[cfg(debug_assertions)]
#[test]
fn a_start_gives_the_times_of_the_journal() {
    let (dir, _) = timed_journal(false);
    let (_manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert_eq!(times_in(&live), after(5));
}

/// The id of the journal of `example.test` in place.
#[cfg(debug_assertions)]
fn journal_id(dir: &tempfile::TempDir) -> [u8; 16] {
    let zones = dir.path().join("state").join(crate::ZONES_DIR);
    Journal::open(&zones, &example_test())
        .unwrap()
        .1
        .header
        .id
        .octets()
}

/// A cut at each point from 0 to 4 keeps the times of the frames up to it, over a restart, and a
/// second cut of the cut chain, one frame back, does the same. A cut takes a zone that the start
/// stops for its journal, so the head mark of the journal, and then of the cut, holds another
/// checksum. Breaks: drop the time change of `Zone::onto`, or the marks of the files in
/// `Zone::from_file`, and the times of a point differ.
#[cfg(debug_assertions)]
#[test]
fn a_cut_and_a_cut_of_the_cut_keep_the_times_of_their_point() {
    for at in 0..=4u64 {
        let (dir, _) = timed_journal(true);
        let decided = cut_at(&dir, Some(at), "cut-1", 5);
        assert!(
            matches!(decided, CutDecision::Cut(_)),
            "at {at}: {decided:?}"
        );
        let (manager, live, replayed) = restarted(&dir);
        assert!(
            replayed.stopped.is_empty(),
            "at {at}: {:?}",
            replayed.stopped
        );
        assert_eq!(times_in(&live), after(at), "the cut at {at}");
        drop(manager);
        if at > 0 {
            let cut = journal_id(&dir);
            set_marks(&stopped(&dir), cut, (0, [0; 32]), (at, [9; 32]));
            let decided = cut_at(&dir, Some(at - 1), "cut-2", 5);
            assert!(
                matches!(decided, CutDecision::Cut(_)),
                "at {at}: {decided:?}"
            );
            let (_manager, live, replayed) = restarted(&dir);
            assert!(
                replayed.stopped.is_empty(),
                "at {at}: {:?}",
                replayed.stopped
            );
            assert_eq!(
                times_in(&live),
                after(at - 1),
                "the cut of the cut at {}",
                at - 1
            );
        }
    }
}

/// A cut that a crash stops after each step of its publication is finished by the next run, and a
/// start then serves the times of its point, never those of the whole journal or of none. The
/// points are 2, and 4, after the deletion of `web`. Break: drop the time change of `Zone::onto`.
#[cfg(debug_assertions)]
#[test]
fn a_cut_that_a_crash_stops_keeps_the_times_of_its_point() {
    for point in [2, 4] {
        for last in [1, 2, 3, 4] {
            let (dir, _) = timed_journal(true);
            assert!(matches!(
                cut_at(&dir, Some(point), "cut-1", last),
                CutDecision::Cut(_)
            ));
            let finished = cut_at(&dir, Some(point), "cut-2", 5);
            assert!(
                matches!(
                    finished,
                    CutDecision::Finished { at, .. } if at == point
                ) || matches!(finished, CutDecision::Cut(_)),
                "point {point}, step {last}: {finished:?}"
            );
            let (_manager, live, replayed) = restarted(&dir);
            assert!(
                replayed.stopped.is_empty(),
                "point {point}, step {last}: {:?}",
                replayed.stopped
            );
            assert_eq!(times_in(&live), after(point), "point {point}, step {last}");
        }
    }
}

/// A rollback to the revision that put the marked files in place, after the journal set and cleared
/// times, serves the times of those files exactly, and so does a restart. A rollback to a revision
/// of the same records with other marks serves those. The later frames of the journal replay over
/// neither. A rollback between files that differ only by marks moves no serial. Breaks: drop the
/// marks of the files in `Zone::from_file`, and the times go; compare the times in the rollback
/// (`same_checkpoint_state` in place of `same_records`), and the serial moves.
#[cfg(debug_assertions)]
#[test]
fn a_rollback_takes_the_times_of_its_files() {
    let (dir, marked) = timed_journal(false);
    let (manager, live, _) = restarted(&dir);
    generation(
        &manager,
        "back",
        Payload::Rollback {
            to: Revision::new(marked),
        },
        300,
    );
    assert_eq!(times_in(&live), after(0));
    drop(manager);
    let (manager, live, _) = restarted(&dir);
    assert_eq!(times_in(&live), after(0), "after a restart");

    generation(
        &manager,
        "other-marks",
        Payload::ReplaceFile {
            path: std::path::PathBuf::from("zones/example-test/records.zone"),
            content: OTHER_MARKS.into(),
        },
        350,
    );
    let other = manager.generations.current().unwrap().unwrap();
    assert_eq!(times_in(&live), [format!("www.example.test. 60 {DAY_4}")]);
    let serial = |live: &Live| {
        live.load()
            .zones
            .iter()
            .find(|zone| zone.id() == &example_test())
            .unwrap()
            .soa()
            .serial
    };
    let before = serial(&live);
    generation(
        &manager,
        "back-again",
        Payload::Rollback {
            to: Revision::new(marked),
        },
        400,
    );
    assert_eq!(times_in(&live), after(0));
    // Files that differ only by marks hold the same records, so the rollback moves no serial: it
    // compares records alone, never times.
    assert_eq!(
        serial(&live),
        before,
        "a rollback of marks alone moves no serial"
    );
    generation(&manager, "forth", Payload::Rollback { to: other }, 450);
    assert_eq!(times_in(&live), [format!("www.example.test. 60 {DAY_4}")]);
    drop(manager);
    let (_manager, live, _) = restarted(&dir);
    assert_eq!(
        times_in(&live),
        [format!("www.example.test. 60 {DAY_4}")],
        "after a restart"
    );
}

/// A restore puts the files of its archive back and the journals it carries, then submits
/// `Payload::Adopt` with the server stopped. Here the archive holds the marked files, which are
/// the files in place, and the timed journal, which the running revision marks. So the zone does
/// not change, and still the adoption marks no journal of it, because a restore puts back files.
/// A start serves the times of the files exactly, and the journal that set and cleared times
/// replays over none of them. Break: take `Payload::Adopt` out of the put back in
/// `ConfigManager::stage_and_flip`, and the marks follow the running revision, so the journal
/// replays.
#[cfg(debug_assertions)]
#[test]
fn a_restore_takes_the_times_of_its_files() {
    let (dir, _) = timed_journal(false);
    let (manager, live, _) = restarted(&dir);
    assert_eq!(times_in(&live), after(5), "before the restore");
    drop(manager);
    let mut manager = stopped(&dir);
    manager.live = None;
    manager
        .submit(
            crate::command::tests::command("adopt", Payload::Adopt),
            UnixSeconds::new(400),
        )
        .unwrap();
    drop(manager);
    let (_manager, live, _) = restarted(&dir);
    assert_eq!(times_in(&live), after(0));
}

/// The SOA of [`MARKED`] at `serial`.
#[cfg(debug_assertions)]
fn soa_at(serial: u32) -> dns_proto::Record<'static> {
    let zone = zone::Zone::read(
        example_test(),
        dns_proto::Name::from_text("example.test").unwrap(),
        MARKED,
    )
    .unwrap();
    let mut soa = zone
        .holds()
        .find(|record| record.record_type() == dns_proto::RecordType::SOA)
        .unwrap()
        .clone();
    if let dns_proto::RData::Soa(fields) = &mut soa.rdata {
        fields.serial = Serial::new(serial);
    }
    soa
}

/// The marked zone with its journal holding `changes`, one frame each from serial 1 on, written in
/// by hand as [`timed_journal`] writes its frames. Each change carries no time, as a frame of a
/// build before a frame carried a time and every frame of a turn off or a turn on.
#[cfg(debug_assertions)]
fn journal_of(changes: &[zone::Change]) -> tempfile::TempDir {
    let (dir, manager) = manager();
    let live = Arc::new(Live::starting());
    let manager = manager.with_live(Arc::clone(&live));
    generation(
        &manager,
        "add-zone",
        Payload::Batch(vec![
            files("zone.toml", ZONE_META),
            files("records.zone", MARKED),
        ]),
        100,
    );
    manager
        .zones()
        .submit_update(command("u1", add("x", 9)), UnixSeconds::new(200))
        .unwrap();
    generation(&manager, "note-1", note_at("one"), 210);
    drop(manager);
    let frames: Vec<Transaction> = changes
        .iter()
        .zip(1u32..)
        .map(|(change, at)| {
            let mut change = change.clone();
            change.removed.insert(0, soa_at(at));
            change.added.insert(0, soa_at(at + 1));
            Transaction::change(
                u64::from(at),
                (Serial::new(at), Serial::new(at + 1)),
                220,
                [u8::try_from(at).unwrap(); 16],
                &change,
            )
            .unwrap()
        })
        .collect();
    rewrite(&dir, &frames, false);
    dir
}

/// A change of `removed`, `added`, `off_removed` and `off_added`, with no time.
#[cfg(debug_assertions)]
fn change_of(
    removed: Vec<dns_proto::Record<'static>>,
    added: Vec<dns_proto::Record<'static>>,
    off: (
        Vec<dns_proto::Record<'static>>,
        Vec<dns_proto::Record<'static>>,
    ),
) -> zone::Change {
    let mut change = zone::Change::default();
    change.removed = removed;
    change.added = added;
    (change.off_removed, change.off_added) = off;
    change
}

/// The text of `records.zone` of the revision of `applied`.
#[cfg(debug_assertions)]
pub(super) fn checkpointed_text(manager: &ConfigManager, applied: &crate::Applied) -> String {
    let files = manager.files_of(applied.revision).unwrap();
    let (text, _) = &files[&std::path::PathBuf::from("zones/example-test/records.zone")];
    String::from_utf8_lossy(text).into_owned()
}

/// A checkpoint and a restart after frames that drop the time of `www` give the head's times, and
/// the kept layout loses the mark of `www`: a new lifetime in a frame of a build before a frame
/// carried a time, which carries no time, and a turn off then a turn on, which carry none. Each
/// case keeps the layout, its spacing and the mark of `web`. Breaks: `change_between` with no
/// times; rule 6 that keeps the mark of a new lifetime with no time.
#[cfg(debug_assertions)]
#[test]
fn a_checkpoint_after_a_time_dropped_by_frames_takes_the_mark_away() {
    let www_60 = host("www", 80, 60);
    let www_600 = host("www", 80, 600);
    let web = format!("web.example.test. 300 {DAY_2}");
    for (label, changes, line) in [
        (
            "a new lifetime with no time in its frame",
            vec![change_of(
                vec![www_60.clone()],
                vec![www_600.clone()],
                (Vec::new(), Vec::new()),
            )],
            "\nwww 600 IN A 192.0.2.80\n",
        ),
        (
            "a turn off and a turn on",
            vec![
                change_of(
                    vec![www_60.clone()],
                    Vec::new(),
                    (Vec::new(), vec![www_60.clone()]),
                ),
                change_of(
                    Vec::new(),
                    vec![www_60.clone()],
                    (vec![www_60.clone()], Vec::new()),
                ),
            ],
            "\nwww 60 IN A 192.0.2.80\n",
        ),
    ] {
        let dir = journal_of(&changes);
        let (manager, live, replayed) = restarted(&dir);
        assert!(
            replayed.stopped.is_empty(),
            "{label}: {:?}",
            replayed.stopped
        );
        assert_eq!(
            times_in(&live),
            std::slice::from_ref(&web),
            "{label}: the head"
        );
        let applied = made(manager.zones().checkpoint(
            &example_test(),
            (
                crate::command::tests::by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(300),
        ));
        let text = checkpointed_text(&manager, &applied);
        assert!(text.contains(line), "{label}: {text}");
        assert!(
            text.contains("\nweb IN A   192.0.2.81 ;refreshed=2026-10-02T00:00:00Z\n"),
            "{label}: the layout is kept: {text}"
        );
        assert_eq!(text.matches(";refreshed=").count(), 1, "{label}: {text}");
        assert_eq!(times_in(&live), std::slice::from_ref(&web), "{label}");
        drop(manager);
        let (_manager, live, _) = restarted(&dir);
        assert_eq!(
            times_in(&live),
            std::slice::from_ref(&web),
            "{label}: restarted"
        );
    }
}

/// A checkpoint and a restart after the five frames of [`timed_journal`], which set and clear times
/// by frames of times alone, give the times of the head, here none, and the text holds no mark.
/// Break: `change_between` with no times, which keeps the marks of the file.
#[cfg(debug_assertions)]
#[test]
fn a_checkpoint_after_frames_of_times_alone_gives_the_times_of_the_head() {
    let (dir, _) = timed_journal(false);
    let (manager, live, _) = restarted(&dir);
    assert_eq!(times_in(&live), after(5));
    let applied = made(manager.zones().checkpoint(
        &example_test(),
        (
            crate::command::tests::by_hand(),
            tadoru_core::rights::Authority::Socket,
            tadoru_core::Acting::server(),
        ),
        UnixSeconds::new(300),
    ));
    let text = checkpointed_text(&manager, &applied);
    assert!(!text.contains(";refreshed="), "{text}");
    assert!(text.contains("www 600 IN A 192.0.2.80\n"), "{text}");
    assert_eq!(times_in(&live), after(5));
    drop(manager);
    let (_manager, live, _) = restarted(&dir);
    assert_eq!(times_in(&live), after(5), "restarted");
}
