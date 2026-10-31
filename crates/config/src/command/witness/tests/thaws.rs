//! The thaw against the serial witness (task 10 of `01-serial-witness.md`, ADR-304).
#![cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]

use super::generation::{
    kept_frozen_journal, manager_rows, records_at, running, seat_row, zone_files,
};
use super::*;

/// The kind of each frame of the journal of zone `id`, with its serials before and after, in order.
pub(super) fn frames_of(dir: &tempfile::TempDir, id: &str) -> Vec<(zone::journal::Kind, u32, u32)> {
    let path = state_root(dir)
        .join(crate::zones::DIR)
        .join(id)
        .join(crate::journal::FILE);
    zone::journal::outline(&std::fs::read(path).unwrap())
        .unwrap()
        .frames
        .iter()
        .map(|frame| (frame.kind, frame.serial_before, frame.serial_after))
        .collect()
}

/// Freeze zone `id` with `manager` at `now`.
pub(super) fn freeze(manager: &ConfigManager, id: &str, now: i64) {
    manager
        .freeze(
            &zone::ZoneId::new(id).unwrap(),
            crate::command::tests::id(&format!("freeze-{now}")),
            crate::command::tests::by_hand(),
            now,
        )
        .unwrap();
}

/// Thaw zone `id` with `manager` at `now`, with `--serial-bump` where `bump`.
pub(super) fn thaw(
    manager: &ConfigManager,
    id: &str,
    now: i64,
    bump: bool,
) -> Result<crate::command::Thaw, CommandError> {
    manager.thaw(
        &zone::ZoneId::new(id).unwrap(),
        crate::command::tests::id(&format!("thaw-{now}")),
        crate::command::tests::by_hand(),
        now,
        match bump {
            true => crate::command::ThawSerial::Bump,
            false => crate::command::ThawSerial::AsWritten,
        },
    )
}

/// Raise the row of `apex` that `manager` holds to `serial`, first serial kept, in memory and in
/// the store.
pub(super) fn raise_row(manager: &ConfigManager, apex: &str, serial: u32) {
    let mut witness = manager.witness_lock();
    let held = witness.as_mut().unwrap();
    let mut row = held.rows.get(&wire(apex)).unwrap().clone();
    row.serial = serial;
    held.store
        .record(&[state::WitnessWrite::Import(row.clone())])
        .unwrap();
    held.rows.insert(row.apex.clone(), row);
}

/// The `records.zone` of zone `id` in the configuration root of `dir`.
pub(super) fn root_text(dir: &tempfile::TempDir, id: &str) -> String {
    std::fs::read_to_string(dir.path().join(format!("config/zones/{id}/records.zone"))).unwrap()
}

/// A thaw that changes the content of the zone writes the row of its serial before its frame, and
/// the next start judges `Same`, with the freeze and the thaw alone in the journal. The control: a
/// thaw with no edit writes no row, and the row keeps its time.
#[test]
fn a_thaw_that_changes_content_writes_the_row() {
    for edited in [true, false] {
        let (dir, manager, live) = running(1);
        freeze(&manager, "lab-test", NOW + 10);
        if edited {
            std::fs::write(
                dir.path().join("config/zones/lab-test/records.zone"),
                records_at("lab.test", 3, 9),
            )
            .unwrap();
        }
        thaw(&manager, "lab-test", NOW + 20, false).unwrap();
        let serial = if edited { 3 } else { 1 };
        assert_eq!(served(&live, "lab-test").0, serial);
        let kept = row(&manager_rows(&manager), "lab.test").cloned().unwrap();
        assert_eq!(kept.serial, serial);
        assert_eq!(kept.served_at, if edited { NOW + 20 } else { NOW });
        drop(manager);
        let (_manager, live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
        replayed.unwrap();
        assert_eq!(stop_in(&live, "lab-test"), Some(None));
        assert_eq!(served(&live, "lab-test").0, serial);
        assert_eq!(
            row(&rows_of(&dir), "lab.test").map(|row| (row.serial, row.served_at)),
            Some((kept.serial, kept.served_at))
        );
        assert_eq!(
            frames_of(&dir, "lab-test"),
            [
                (zone::journal::Kind::Freeze, 1, 1),
                (zone::journal::Kind::Thaw, 1, serial)
            ]
        );
    }
}

/// `--serial-bump` moves the serial past the row in the one frame of the thaw, where no record
/// changed. `lab.test` served 5 while frozen at 1, as a crash that spent serials leaves it. The
/// bump thaws to 6: the root holds it, the row holds it, and the thaw frame goes from 1 to 6. The
/// control: a plain thaw of the same zone is refused, and names the bump and serial 6.
#[test]
fn a_bump_moves_past_the_row_with_no_change_of_records() {
    for bump in [true, false] {
        let (dir, manager, live) = running(1);
        freeze(&manager, "lab-test", NOW + 10);
        raise_row(&manager, "lab.test", 5);
        let thawed = thaw(&manager, "lab-test", NOW + 20, bump);
        match bump {
            true => {
                thawed.unwrap();
                assert_eq!(served(&live, "lab-test").0, 6);
                assert_eq!(
                    row(&manager_rows(&manager), "lab.test").map(|row| row.serial),
                    Some(6)
                );
                assert!(root_text(&dir, "lab-test").contains("(6 3600"));
                assert_eq!(
                    frames_of(&dir, "lab-test"),
                    [
                        (zone::journal::Kind::Freeze, 1, 1),
                        (zone::journal::Kind::Thaw, 1, 6)
                    ]
                );
            }
            false => {
                let refusal = thawed.unwrap_err().to_string();
                assert!(
                    refusal.contains(
                        "tadoru zone thaw lab-test --serial-bump`, which writes serial 6"
                    ) && refusal.contains("such as 6"),
                    "{refusal}"
                );
                assert_eq!(served(&live, "lab-test").0, 1);
                assert_eq!(frames_of(&dir, "lab-test").len(), 1);
            }
        }
    }
}

/// A thaw that no serial moves past its row in one frame is refused before any write, and names
/// the way out (W10-002). The history is spent where F = 0 and H = W = 2^31 - 1. A serial has room,
/// and none is one step ahead of H, where F = H + 100 and W = H + 2^31 - 1. The spent history
/// names the reset. The case out of reach names no command: a cut or a remake does not drop a
/// standing freeze, and a reset keeps W, so none of them is a way out (R-W102-003). The zone stays
/// frozen, and the row stays.
#[test]
fn a_thaw_with_no_room_or_no_reach_names_its_way_out() {
    // The history spent: an edit with a new record at 5 needs a serial past 2^31 - 1.
    let (dir, manager, live) = running(0);
    generation(
        &manager,
        "last",
        super::generation::replaced(records_at("lab.test", (1 << 31) - 1, 7)),
        NOW + 5,
    );
    freeze(&manager, "lab-test", NOW + 10);
    std::fs::write(
        dir.path().join("config/zones/lab-test/records.zone"),
        records_at("lab.test", 5, 9),
    )
    .unwrap();
    for bump in [true, false] {
        let refusal = thaw(&manager, "lab-test", NOW + 20, bump)
            .unwrap_err()
            .to_string();
        assert!(
            refusal.contains("the last serial inside 2^31 from its first serial 0")
                && refusal.contains("tadoru zone witness reset lab.test"),
            "{refusal}"
        );
    }
    assert_eq!(served(&live, "lab-test").0, (1 << 31) - 1);
    assert_eq!(frames_of(&dir, "lab-test").len(), 1);

    // Out of reach: `new-test` is made over a journal frozen at H = 1000, where `new.test` served
    // 1100 first, and its row then holds H + 2^31 - 1.
    let (dir, manager, _live) = running(1);
    kept_frozen_journal(&dir, "new-test", 1000);
    seat_row(&manager, "new.test", 1100);
    generation(
        &manager,
        "new",
        zone_files("new-test", "new.test", 1000, 9),
        NOW + 10,
    );
    // The projection leaves the files of a frozen zone alone, so the thaw meets them as an
    // operator writes them into the root.
    let root = dir.path().join("config/zones/new-test");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(
        root.join("zone.toml"),
        "name = \"new.test\"\nkind = \"primary\"\n",
    )
    .unwrap();
    std::fs::write(root.join("records.zone"), records_at("new.test", 1000, 9)).unwrap();
    raise_row(&manager, "new.test", 1000 + (1 << 31) - 1);
    let refusal = thaw(&manager, "new-test", NOW + 20, true)
        .unwrap_err()
        .to_string();
    assert!(
        refusal.contains("no serial lies one step ahead of 1000 and ahead of 2147484647")
            && !refusal.contains("reset")
            && !refusal.contains("journal cut")
            && !refusal.contains("tadoru "),
        "{refusal}"
    );
    assert_eq!(
        row(&manager_rows(&manager), "new.test").map(|row| (row.first, row.serial)),
        Some((1100, 2_147_484_647))
    );
}

/// A thaw that moves a frozen zone to an apex whose row is fenced is refused before its record,
/// with the reason of the fence, plain and with `--serial-bump` alike (R-W10-002): the thaw would
/// commit and publish the zone stopped. The zone stays frozen at its old apex. The control: the
/// same move to an apex whose row served lands.
#[test]
fn a_thaw_to_an_apex_that_the_witness_stops_is_refused() {
    for fenced in [true, false] {
        let (dir, manager, live) = running(1);
        seat_row(&manager, "other.test", 50);
        if fenced {
            let mut witness = manager.witness_lock();
            let held = witness.as_mut().unwrap();
            let mut row = held.rows.get(&wire("other.test")).unwrap().clone();
            row.state = WitnessState::Fenced;
            held.store
                .record(&[state::WitnessWrite::Import(row.clone())])
                .unwrap();
            held.rows.insert(row.apex.clone(), row);
        }
        freeze(&manager, "lab-test", NOW + 10);
        std::fs::write(
            dir.path().join("config/zones/lab-test/zone.toml"),
            "name = \"other.test\"\nkind = \"primary\"\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("config/zones/lab-test/records.zone"),
            records_at("other.test", 60, 9),
        )
        .unwrap();
        for bump in [false, true] {
            let thawed = thaw(&manager, "lab-test", NOW + 20 + i64::from(bump), bump);
            match fenced {
                true => {
                    let refusal = thawed.unwrap_err().to_string();
                    assert!(
                        refusal.contains("the zone is stopped: witness-fenced"),
                        "{refusal}"
                    );
                    assert_eq!(served(&live, "lab-test").0, 1);
                    assert_eq!(frames_of(&dir, "lab-test").len(), 1);
                }
                false => {
                    thawed.unwrap();
                    assert_eq!(served(&live, "lab-test").0, 60);
                    break;
                }
            }
        }
    }
}

/// A thaw whose edit turns the zone off is not judged against the row, as the serve gate does not
/// judge a zone turned off (R-W102-002). `lab-test` is frozen and edited to a zone turned off at
/// `other.test`, whose row is fenced. A freeze takes no zone turned off, so phase 09 refuses such a
/// thaw, with its way out: thaw first, then turn the zone off. That refusal comes, plain and with
/// `--serial-bump`, and not the stop of the fence, which no zone turned off meets. The zone stays
/// frozen, and the row stays fenced at 50. The control, with the zone turned on, is the refusal of
/// the fence in the test above.
#[test]
fn a_thaw_that_turns_its_zone_off_is_not_judged() {
    let (dir, manager, live) = running(1);
    seat_row(&manager, "other.test", 50);
    {
        let mut witness = manager.witness_lock();
        let held = witness.as_mut().unwrap();
        let mut row = held.rows.get(&wire("other.test")).unwrap().clone();
        row.state = WitnessState::Fenced;
        held.store
            .record(&[state::WitnessWrite::Import(row.clone())])
            .unwrap();
        held.rows.insert(row.apex.clone(), row);
    }
    freeze(&manager, "lab-test", NOW + 10);
    std::fs::write(
        dir.path().join("config/zones/lab-test/zone.toml"),
        "name = \"other.test\"\nkind = \"primary\"\nenabled = false\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("config/zones/lab-test/records.zone"),
        records_at("other.test", 60, 9),
    )
    .unwrap();
    for bump in [false, true] {
        let refusal = thaw(&manager, "lab-test", NOW + 20 + i64::from(bump), bump)
            .unwrap_err()
            .to_string();
        assert!(
            refusal.contains("the edit turns the zone off. Thaw it first, then turn it off")
                && !refusal.contains("witness-fenced"),
            "bump {bump}: {refusal}"
        );
    }
    assert_eq!(served(&live, "lab-test").0, 1);
    assert_eq!(frames_of(&dir, "lab-test").len(), 1);
    let rows = manager_rows(&manager);
    let fenced = row(&rows, "other.test").unwrap();
    assert_eq!((fenced.serial, fenced.state), (50, WitnessState::Fenced));
}

/// A plain thaw of an edit at or past the bound from the first serial names the first serial
/// and the bound, and the bump, as the refusal of an edit does (R-W10A-003). `lab.test` served
/// 1000 first and 1100 last, and is frozen at 1100 with an edit at 1000 + 2^31 + 5. The bump
/// writes 1101.
#[test]
fn a_plain_thaw_past_the_bound_names_the_bound() {
    let (dir, manager, live) = running(1000);
    generation(
        &manager,
        "last",
        super::generation::replaced(records_at("lab.test", 1100, 7)),
        NOW + 5,
    );
    freeze(&manager, "lab-test", NOW + 10);
    std::fs::write(
        dir.path().join("config/zones/lab-test/records.zone"),
        records_at("lab.test", 1000 + (1 << 31) + 5, 9),
    )
    .unwrap();
    let refusal = thaw(&manager, "lab-test", NOW + 20, false)
        .unwrap_err()
        .to_string();
    assert!(
        refusal.contains("at or past 2^31 from the first serial 1000")
            && refusal.contains("--serial-bump`, which writes serial 1101")
            && refusal.contains("less than 2^31 from 1000"),
        "{refusal}"
    );
    assert_eq!(served(&live, "lab-test").0, 1100);
    thaw(&manager, "lab-test", NOW + 30, true).unwrap();
    assert_eq!(served(&live, "lab-test").0, 1101);
}

/// A thaw sent by `submit`, as any path can send a command, whose files are behind the row, is
/// refused by the serve gate of its generation before its stage, its rows and its frame (W10-004).
/// `example.test` waits frozen at 2 behind its row, and the thaw keeps its files at 2: its record
/// holds, so `check_thaw` passes, and the gate refuses the move. Nothing runs, nothing is written,
/// and the zone stays frozen. The control: the same thaw of a zone at its row lands.
#[test]
fn a_thaw_sent_around_the_command_is_refused_by_the_gate() {
    for behind in [true, false] {
        let (dir, manager, live) = match behind {
            true => super::waits::example_waiting(true),
            false => {
                let (dir, manager, _live) = serving();
                manager
                    .submit_update(command("u1", add("a", 1)), 200)
                    .unwrap();
                freeze(&manager, "example-test", 250);
                drop(manager);
                let (manager, live, _witness, replayed) = started(&dir, NOW, |_| {});
                replayed.unwrap();
                (dir, manager, live)
            }
        };
        let id = super::waits::example();
        let frames = frames_of(&dir, "example-test");
        let (zone::journal::Kind::Freeze, head, _) = frames[frames.len() - 1] else {
            panic!("{frames:?}");
        };
        let rows = manager_rows(&manager);
        let running = manager.generations.current().unwrap();
        let command_id = crate::command::tests::id("raw-thaw");
        let thaw = crate::generation::ThawRecord {
            zone: id.as_str().to_owned(),
            sequence: u64::try_from(frames.len()).unwrap() + 1,
            serial_before: head,
            serial_after: head,
            time: u64::try_from(NOW + 120).unwrap(),
            command: crate::command::updates::command_digest(&command_id),
            bumped_from: None,
        };
        let submitted = manager.submit(
            crate::command::Command {
                id: command_id,
                origin: crate::command::tests::by_hand(),
                revision: None,
                payload: Payload::Thaw {
                    zone: id.clone(),
                    files: Vec::new(),
                    thaw,
                },
            },
            NOW + 120,
        );
        match behind {
            true => {
                let refusal = submitted.unwrap_err().to_string();
                assert!(
                    refusal.contains("the serial of the thaw does not move past it")
                        && refusal.contains("--serial-bump"),
                    "{refusal}"
                );
                assert_eq!(manager.generations.current().unwrap(), running);
                assert_eq!(manager_rows(&manager), rows);
                assert_eq!(frames_of(&dir, "example-test"), frames);
                assert!(stop_in(&live, "example-test").unwrap().is_some());
            }
            false => {
                submitted.unwrap();
                assert_eq!(stop_in(&live, "example-test"), Some(None));
                assert_eq!(
                    frames_of(&dir, "example-test").last().map(|frame| frame.0),
                    Some(zone::journal::Kind::Thaw)
                );
            }
        }
    }
}
