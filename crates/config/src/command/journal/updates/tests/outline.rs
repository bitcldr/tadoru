//! The memory and the time of the readers of a journal at an update and at a start. An update reads
//! the outline of its journal, which keeps no record. The replay of a start keeps every record of
//! the journal that it replays, and reads the journal once for it.
//!
//! The file uses only what a build before the outline holds, so the measure runs on that build too:
//! `cargo test --release -p config --lib -- --ignored measure_a_start_and_an_update --nocapture`.
//! Linux with glibc only, as its `mod` line says, because the threshold of `malloc` that the
//! harness sets is that of glibc.

use super::*;

/// A change at sequence `sequence` that removes `removed` addresses of `a.`, as the octets of one
/// frame, built here so that no record is decoded to make it.
fn frame_of_short_records(sequence: u64, removed: usize) -> Vec<u8> {
    // An address of `a.` in wire form, 17 octets, and its flag of a deletion.
    let record = [1, b'a', 0, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4, 192, 0, 2, 1, 0];
    // The kind, the sequence, the two serials, the time, the command, two counts and the checksum.
    let length = 1 + 8 + 4 + 4 + 8 + 16 + 4 + record.len() * removed + 4 + 32;
    let length = u32::try_from(length).unwrap();
    let mut frame = Vec::with_capacity(8 + usize::try_from(length).unwrap());
    frame.extend_from_slice(&length.to_be_bytes());
    frame.extend_from_slice(&blake3::hash(&length.to_be_bytes()).as_bytes()[..4]);
    frame.push(0);
    frame.extend_from_slice(&sequence.to_be_bytes());
    frame.extend_from_slice(&7u32.to_be_bytes());
    frame.extend_from_slice(&8u32.to_be_bytes());
    frame.extend_from_slice(&1_791_374_400u64.to_be_bytes());
    frame.extend_from_slice(&[5; 16]);
    frame.extend_from_slice(&u32::try_from(removed).unwrap().to_be_bytes());
    for _ in 0..removed {
        frame.extend_from_slice(&record);
    }
    frame.extend_from_slice(&0u32.to_be_bytes());
    let checksum = *blake3::hash(&frame).as_bytes();
    frame.extend_from_slice(&checksum);
    frame
}

/// The journal of a zone served after one update, with the frame of `directory`, `frame`, appended
/// to it as octets: a frame past the head of this process, which the next update reads whole and
/// refuses as lost.
fn served_with_a_long_frame(directory: &std::path::Path) -> (tempfile::TempDir, ConfigManager) {
    use std::io::Write as _;
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add_host()), UnixSeconds::new(200))
        .unwrap();
    let frame = std::fs::read(directory.join("frame")).unwrap();
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .open(journal(&dir))
        .unwrap();
    file.write_all(&frame).unwrap();
    drop(file);
    (dir, manager)
}

/// An update reads the outline of its journal, and holds no record of it. Over a journal whose
/// last frame removes 500,000 short records, about 9 MB, the update holds below twice the frame and
/// 4 MiB, where it held every record, about ten times the frame. It refuses the update as lost,
/// because the frame is past the head of this process. Every way to that refusal comes after the
/// whole journal is read, so the step measures that reading. The control, the reading of the whole
/// journal after the same steps, keeps the records and reaches four times the frame.
#[test]
fn an_update_holds_no_record_of_its_journal() {
    use crate::peak::{can_measure, child_step, in_a_child, peak_of, report};
    const TEST: &str =
        "command::journal::updates::tests::outline::an_update_holds_no_record_of_its_journal";
    if let Some((step, directory)) = child_step() {
        // The children of the measure below run as this test, because the harness starts a child
        // without `--ignored`.
        if step == "past" || step == "below" {
            report(peak_of(|| {
                let (_manager, replayed) = start(&directory.join(&step));
                assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
            }));
            return;
        }
        let (dir, manager) = served_with_a_long_frame(&directory);
        match step.as_str() {
            "read" => report(peak_of(|| {
                let bytes = std::fs::read(journal(&dir)).unwrap();
                let reading = zone::journal::read(&bytes).unwrap();
                assert_eq!(reading.transactions.len(), 2);
            })),
            "update" => report(peak_of(|| {
                let refused = manager
                    .zones()
                    .submit_update(command("u2", add("b", 2)), UnixSeconds::new(300))
                    .unwrap_err();
                assert!(
                    refused
                        .to_string()
                        .contains("is lost or differs from what is known of it"),
                    "the update past the head: {refused}"
                );
            })),
            other => panic!("no step {other}"),
        }
        return;
    }
    if !can_measure() {
        return;
    }
    let directory = tempfile::tempdir().unwrap();
    let frame = frame_of_short_records(2, 500_000);
    let octets = u64::try_from(frame.len()).unwrap();
    std::fs::write(directory.path().join("frame"), &frame).unwrap();
    drop(frame);
    let Some(control) = in_a_child(TEST, "read", directory.path()) else {
        return;
    };
    assert!(
        control >= 4 * octets,
        "the reading of a frame of {octets} octets raised the peak by {control}, so the measure \
         does not see the records it keeps"
    );
    let Some(peak) = in_a_child(TEST, "update", directory.path()) else {
        return;
    };
    assert!(
        peak <= 2 * octets + 4 * 1024 * 1024,
        "the update held {peak} octets for a frame of {octets}"
    );
}

/// An update that adds `count` addresses, `h<from>.example.test` and on, one at each name.
fn many(from: usize, count: usize) -> Update<'static> {
    let mut bytes = vec![0x12, 0x34, 0x28, 0x00, 0, 1, 0, 0];
    bytes.extend_from_slice(&u16::try_from(count).unwrap().to_be_bytes());
    bytes.extend_from_slice(&[0, 0]);
    bytes.extend_from_slice(b"\x07example\x04test\x00\x00\x06\x00\x01");
    for at in from..from + count {
        let label = format!("h{at}");
        bytes.push(u8::try_from(label.len()).unwrap());
        bytes.extend_from_slice(label.as_bytes());
        bytes.extend_from_slice(b"\x07example\x04test\x00");
        let address = u32::try_from(at).unwrap().to_be_bytes();
        bytes.extend_from_slice(&[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4]);
        bytes.extend_from_slice(&[10, address[1], address[2], address[3]]);
    }
    Update::parse(&bytes).unwrap().into_owned()
}

/// The start of the manager of the state root of `directory`, as the binary starts: the recovery,
/// then the replay of the journals and its publish.
fn start(directory: &std::path::Path) -> (ConfigManager, Replayed) {
    let live = Arc::new(Live::starting());
    let manager = ConfigManager::open(&crate::command::tests::roots_of_path(directory))
        .unwrap()
        .with_live(Arc::clone(&live));
    manager.recover(UnixSeconds::new(190)).unwrap();
    let replayed = replay_start(&manager, &live);
    (manager, replayed)
}

/// The median of three timings that `sample` gives, in milliseconds. Each sample times what it
/// measures alone, and leaves out what it makes before and drops after.
fn median_ms(mut sample: impl FnMut() -> std::time::Duration) -> f64 {
    let mut times: Vec<f64> = (0..3).map(|_| sample().as_secs_f64() * 1000.0).collect();
    times.sort_by(f64::total_cmp);
    times[1]
}

/// The count of whole frames of the journal of `dir`, read whole.
fn frames_in(dir: &tempfile::TempDir) -> usize {
    let bytes = std::fs::read(journal(dir)).unwrap();
    zone::journal::read(&bytes).unwrap().transactions.len()
}

/// The peak and the time of a start, and the time of an update over a long journal, for
/// the benchmarks. It prints them. Each child runs the start over the state
/// root that the parent made, in a fresh process, as the test of the update above.
///
/// - `past`: 50 updates of 1,000 addresses each, 50,000 records past the base of the zone. The
///   start replays the 50 frames.
/// - `below`: the same journal after a checkpoint, so that its base is its head and the start
///   replays no frame. The replay still reads the journal whole.
/// - `update`: an update over a journal of 999 updates of one address past the base, below the
///   trigger of 1,000. Each sample starts from a journal of its own, made the same way.
///
/// Each time covers the step alone: the start, or the update. It leaves out what the sample makes
/// before the step and drops after it.
#[test]
#[ignore = "a measure for the benchmark page, run by hand in a release build"]
fn measure_a_start_and_an_update() {
    use crate::peak::{can_measure, child_step, in_a_child};
    const TEST: &str =
        "command::journal::updates::tests::outline::an_update_holds_no_record_of_its_journal";
    if child_step().is_some() {
        return;
    }
    let made_with = |name: &str, checkpoint: bool| -> tempfile::TempDir {
        let (dir, manager, _live) = serving();
        for at in 0..50 {
            let update = command(&format!("m{at}"), many(at * 1_000, 1_000));
            let done = manager
                .zones()
                .submit_update(update, UnixSeconds::new(200 + i64::try_from(at).unwrap()));
            assert_eq!(done.unwrap(), UpdateDone::Applied);
        }
        assert_eq!(frames_in(&dir), 50, "{name}: a frame for each update");
        if checkpoint {
            made(manager.zones().checkpoint(
                &example_test(),
                (
                    crate::command::tests::by_hand(),
                    tadoru_core::rights::Authority::Socket,
                    tadoru_core::Acting::server(),
                ),
                UnixSeconds::new(300),
            ));
            let running = manager.generations.current().unwrap().unwrap();
            let record = manager.recorded_generation(running).unwrap().unwrap();
            let marks = record
                .journals
                .iter()
                .find(|marks| marks.zone == "example-test")
                .unwrap();
            assert_eq!(marks.base, marks.head, "{name}: the base is the head");
        }
        drop(manager);
        let file = std::fs::metadata(journal(&dir)).unwrap().len();
        println!("MEASURE {name} journal {file} octets");
        dir
    };
    let root = tempfile::tempdir().unwrap();
    for (name, checkpoint, replays) in [("past", false, 50), ("below", true, 0)] {
        let dir = made_with(name, checkpoint);
        let at = root.path().join(name);
        std::fs::rename(dir.path(), &at).unwrap();
        std::mem::forget(dir);
        let (_manager, replayed) = start(&at);
        let count = replayed
            .replayed
            .iter()
            .find(|(zone, _)| *zone == example_test())
            .map_or(0, |(_, count)| *count);
        assert_eq!(count, replays, "{name}: the frames that the start replays");
        let time = median_ms(|| {
            let started = std::time::Instant::now();
            let opened = start(&at);
            let took = started.elapsed();
            drop(opened);
            took
        });
        let peak = can_measure()
            .then(|| in_a_child(TEST, name, root.path()))
            .flatten();
        println!("MEASURE start {name} time {time:.1} ms peak {peak:?}");
    }
    let time = median_ms(|| {
        let (dir, manager, _live) = serving();
        for at in 0..999 {
            let update = command(&format!("u{at}"), many(at, 1));
            let done = manager
                .zones()
                .submit_update(update, UnixSeconds::new(400 + i64::try_from(at).unwrap()));
            assert_eq!(done.unwrap(), UpdateDone::Applied);
        }
        assert_eq!(frames_in(&dir), 999, "999 frames before the update");
        let due = manager
            .checkpoints
            .lock()
            .unwrap()
            .due
            .contains_key(&example_test());
        assert!(
            !due,
            "the zone is not due for a checkpoint before the update"
        );
        let update = command("u999", many(999, 1));
        let started = std::time::Instant::now();
        let done = manager
            .zones()
            .submit_update(update, UnixSeconds::new(2_000));
        let took = started.elapsed();
        assert_eq!(done.unwrap(), UpdateDone::Applied);
        took
    });
    println!("MEASURE update past 999 frames time {time:.2} ms");
}
