//! The thaw against the serial witness.

use super::generation::{
    kept_frozen_journal, manager_rows, records_at, running, seat_row, zone_files,
};
use super::*;
use dns_proto::Serial;
use tadoru_core::UnixSeconds;

/// The kind of each frame of the journal of zone `id`, with its serials before and after, in order.
pub(super) fn frames_of(dir: &tempfile::TempDir, id: &str) -> Vec<(zone::journal::Kind, u32, u32)> {
    let path = state_root(dir)
        .join(crate::ZONES_DIR)
        .join(id)
        .join(zone_store::journal::FILE);
    zone::journal::outline(&std::fs::read(path).unwrap())
        .unwrap()
        .frames
        .iter()
        .map(|frame| {
            (
                frame.kind,
                frame.serial_before.value(),
                frame.serial_after.value(),
            )
        })
        .collect()
}

/// Freeze zone `id` with `manager` at `now`.
pub(super) fn freeze(manager: &ConfigManager, id: &str, now: i64) {
    manager
        .zones()
        .freeze(
            &zone::ZoneId::new(id).unwrap(),
            crate::command::tests::id(&format!("freeze-{now}")),
            (
                crate::command::tests::by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(now),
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
    manager.zones().thaw(
        &zone::ZoneId::new(id).unwrap(),
        crate::command::tests::id(&format!("thaw-{now}")),
        (
            crate::command::tests::by_hand(),
            tadoru_core::rights::Authority::Socket,
            tadoru_core::Acting::server(),
        ),
        UnixSeconds::new(now),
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
    row.serial = Serial::new(serial);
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
        assert_eq!(
            kept.served_at,
            UnixSeconds::new(if edited { NOW + 20 } else { NOW })
        );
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
                    Some(Serial::new(6))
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

/// A thaw that no serial moves past its row in one frame is refused before any write, and names the
/// way out. The history is spent where F = 0 and H = W = 2^31 - 1. A serial has room, and none is
/// one step ahead of H, where F = H + 100 and W = H + 2^31 - 1. The spent history names the reset.
/// The case out of reach names the thaw with the server stopped and no reset: a cut or a remake
/// does not drop a standing freeze, and a reset keeps W. The zone stays frozen, and the row stays.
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
            && refusal
                .contains("`tadoru zone thaw new-test --serial-bump` with the server stopped")
            && !refusal.contains("reset")
            && !refusal.contains("journal cut"),
        "{refusal}"
    );
    assert_eq!(
        row(&manager_rows(&manager), "new.test").map(|row| (row.first, row.serial)),
        Some((Serial::new(1100), Serial::new(2_147_484_647)))
    );
}

/// A thaw that moves a frozen zone to an apex whose row is fenced is refused before its record,
/// with the reason of the fence, plain and with `--serial-bump` alike: the thaw would commit and
/// publish the zone stopped. The zone stays frozen at its old apex. The control: the same move to
/// an apex whose row served lands.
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
/// judge a zone turned off. `lab-test` is frozen and edited to a zone turned off at `other.test`,
/// whose row is fenced. A freeze takes no zone turned off, so such a thaw is refused, with its way
/// out: thaw first, then turn the zone off. That refusal comes, plain and with `--serial-bump`,
/// and not the stop of the fence, which no zone turned off meets. The zone stays frozen, and the
/// row stays fenced at 50. The control, with the zone turned on, is the refusal of the fence in
/// the test above.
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
    assert_eq!(
        (fenced.serial, fenced.state),
        (Serial::new(50), WitnessState::Fenced)
    );
}

/// A plain thaw of an edit at or past the bound from the first serial names the first serial and
/// the bound, and the bump, as the refusal of an edit does. `lab.test` served 1000 first and 1100
/// last, and is frozen at 1100 with an edit at 1000 + 2^31 + 5. The bump writes 1101.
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
/// refused by the serve gate of its generation before its stage, its rows and its frame.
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
                    .zones()
                    .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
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
            serial_before: Serial::new(head),
            serial_after: Serial::new(head),
            time: u64::try_from(NOW + 120).unwrap(),
            command: crate::command::journal::updates::command_digest(&command_id),
            bumped_from: None,
        };
        let submitted = manager.submit(
            crate::command::Command {
                id: command_id,
                origin: crate::command::tests::by_hand(),
                authority: tadoru_core::rights::Authority::Socket,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: Payload::Thaw {
                    zone: id.clone(),
                    files: Vec::new(),
                    thaw,
                },
            },
            UnixSeconds::new(NOW + 120),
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

/// A frozen zone whose row lies H + 2^31 - 2 ahead of its head H thaws in one frame to H + 2^31 -
/// 1, and the next start replays it with nothing between the freeze and the thaw, and judges
/// `Same`. The control: a row at H + 2^31 - 1, with F = H, leaves no serial inside the bound, and
/// the bump is refused with the reset, before any write.
#[test]
fn a_frozen_zone_raised_to_2_pow_31_minus_2_thaws_in_one_frame() {
    const H: u32 = 1000;
    for (raised, lands) in [(H + (1 << 31) - 2, true), (H + (1 << 31) - 1, false)] {
        let (dir, manager, live) = running(H);
        freeze(&manager, "lab-test", NOW + 10);
        raise_row(&manager, "lab.test", raised);
        let thawed = thaw(&manager, "lab-test", NOW + 20, true);
        match lands {
            true => {
                thawed.unwrap();
                let to = H + (1 << 31) - 1;
                assert_eq!(served(&live, "lab-test").0, to);
                drop(manager);
                let (_manager, live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
                replayed.unwrap();
                assert_eq!(stop_in(&live, "lab-test"), Some(None));
                assert_eq!(served(&live, "lab-test").0, to);
                assert_eq!(
                    row(&rows_of(&dir), "lab.test").map(|row| (row.first, row.serial)),
                    Some((Serial::new(H), Serial::new(to)))
                );
                assert_eq!(
                    frames_of(&dir, "lab-test"),
                    [
                        (zone::journal::Kind::Freeze, H, H),
                        (zone::journal::Kind::Thaw, H, to)
                    ]
                );
            }
            false => {
                let refusal = thawed.unwrap_err().to_string();
                assert!(
                    refusal.contains("tadoru zone witness reset lab.test"),
                    "{refusal}"
                );
                assert_eq!(served(&live, "lab-test").0, H);
                assert_eq!(frames_of(&dir, "lab-test").len(), 1);
            }
        }
    }
}

/// `new-test`, at `new.test`, made over a journal frozen at `head` by the scheme `unixtime`, where
/// the apex served `first` first, with its row then raised to `witness`. The projection leaves the
/// files of a frozen zone alone, so the root gets them as an operator writes them.
fn frozen_unixtime_zone(
    head: u32,
    first: u32,
    witness: u32,
) -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, manager, live) = running(1);
    kept_frozen_journal(&dir, "new-test", head);
    seat_row(&manager, "new.test", first);
    let meta = "name = \"new.test\"\nkind = \"primary\"\nserial = \"unixtime\"\n";
    let file = |name: &str, content: String| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/new-test/{name}")),
        content,
    };
    generation(
        &manager,
        "new",
        Payload::Batch(vec![
            file("zone.toml", meta.to_owned()),
            file("records.zone", records_at("new.test", head, 9)),
        ]),
        NOW + 10,
    );
    let root = dir.path().join("config/zones/new-test");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("zone.toml"), meta).unwrap();
    std::fs::write(root.join("records.zone"), records_at("new.test", head, 9)).unwrap();
    if witness != first {
        raise_row(&manager, "new.test", witness);
    }
    (dir, manager, live)
}

/// A clock of `unixtime` that jumps past the reach of one frame from H gives way to W + 1. At the
/// time T of the thaw, H = T - 2^31 - 5, F = H + 100 and W = T - 7: the judgment gives T, inside the
/// bound from F, and T is not one step ahead of H, so the bump writes W + 1 = T - 6. The control:
/// H = T - 107 with F = W = T - 7, where T is one step ahead of H, writes T.
#[test]
fn a_clock_that_jumps_past_one_frame_takes_the_serial_after_the_row() {
    let at = NOW + 20;
    let t = u32::try_from(at).unwrap();
    for jumps in [true, false] {
        let (head, first, witness) = match jumps {
            true => {
                let head = t.wrapping_sub(1 << 31).wrapping_sub(5);
                (head, head.wrapping_add(100), t - 7)
            }
            false => (t - 107, t - 7, t - 7),
        };
        let (dir, manager, live) = frozen_unixtime_zone(head, first, witness);
        thaw(&manager, "new-test", at, true).unwrap();
        let expected = if jumps { t - 6 } else { t };
        assert_eq!(served(&live, "new-test").0, expected, "jumps: {jumps}");
        assert_eq!(
            frames_of(&dir, "new-test").last().copied(),
            Some((zone::journal::Kind::Thaw, head, expected))
        );
    }
}

/// A thaw under the scheme `date` across midnight UTC, and with the clock behind the row.
/// `lab.test` serves 2026103105 by `date`, and is frozen with an edit that keeps the serial. A bump
/// at 2026-11-01 00:00:05 UTC writes 2026110100, the first serial of the new day. A bump with the
/// clock at 2026-10-30, behind the row, counts on: 2026103106. The control: a plain thaw of the
/// same edit is refused with the bump.
#[test]
fn a_thaw_under_date_crosses_midnight_and_counts_on_behind_the_clock() {
    const SERIAL: u32 = 2_026_103_105;
    const LATE: i64 = 1_793_491_140;
    for (at, expected) in [
        (1_793_491_205_i64, Some(2_026_110_100_u32)),
        (1_793_361_600, Some(2_026_103_106)),
        (1_793_491_205, None),
    ] {
        let (dir, manager, _live) = serving();
        super::waits::add_lab(&manager, SERIAL, "date", LATE);
        drop(manager);
        let (manager, live, _witness, replayed) = started(&dir, LATE, |_| {});
        replayed.unwrap();
        freeze(&manager, "lab-test", LATE + 10);
        std::fs::write(
            dir.path().join("config/zones/lab-test/records.zone"),
            records_at("lab.test", SERIAL, 9),
        )
        .unwrap();
        let thawed = thaw(&manager, "lab-test", at, expected.is_some());
        match expected {
            Some(serial) => {
                thawed.unwrap();
                assert_eq!(served(&live, "lab-test").0, serial);
            }
            None => {
                let refusal = thawed.unwrap_err().to_string();
                assert!(
                    refusal.contains("--serial-bump`, which writes serial 2026110100"),
                    "{refusal}"
                );
                assert_eq!(served(&live, "lab-test").0, SERIAL);
            }
        }
    }
}

/// The crash points of a bump that moves past its row: before the rows, after them and before the
/// flip, and an append of the thaw that fails. Each next start serves the bumped serial, the row
/// holds it, and the journal holds the freeze and the thaw. Where the start cannot finish the
/// staged generation, the old frozen zone waits behind a row at the bumped serial, and the next
/// bump writes the serial after it: one extra serial. Where that serial was the last one frame from
/// H, the start stops the zone with `witness-bound`, and the next thaw is refused with that stop. A
/// crash after the flip and before the append of the thaw ends as the failed append does.
#[test]
fn a_bump_that_crashes_serves_its_serial_at_the_next_start() {
    use crate::command::CrashBefore;
    for at in [
        Some(CrashBefore::Rows),
        Some(CrashBefore::Flip),
        Some(CrashBefore::UnmovedWarning),
        None,
    ] {
        let (dir, manager, live) = running(1);
        freeze(&manager, "lab-test", NOW + 10);
        raise_row(&manager, "lab.test", 5);
        drop(live);
        match at {
            Some(at) => {
                crate::command::CRASH_BEFORE.with(|crash| crash.set(Some(at)));
                let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    thaw(&manager, "lab-test", NOW + 20, true)
                }));
                crate::command::CRASH_BEFORE.with(|crash| crash.set(None));
                assert!(crashed.is_err(), "{at:?}");
            }
            None => {
                crate::command::zone_files::thaw::FAIL_THAW_APPEND.with(|fail| fail.set(true));
                let thawed = thaw(&manager, "lab-test", NOW + 20, true).unwrap();
                assert!(
                    matches!(thawed, crate::command::Thaw::Unfinished { .. }),
                    "{thawed:?}"
                );
            }
        }
        drop(manager);
        let (_manager, live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
        replayed.unwrap();
        assert_eq!(stop_in(&live, "lab-test"), Some(None), "{at:?}");
        assert_eq!(served(&live, "lab-test").0, 6, "{at:?}");
        assert_eq!(
            row(&rows_of(&dir), "lab.test").map(|row| row.serial),
            Some(Serial::new(6)),
            "{at:?}"
        );
        assert_eq!(
            frames_of(&dir, "lab-test"),
            [
                (zone::journal::Kind::Freeze, 1, 1),
                (zone::journal::Kind::Thaw, 1, 6)
            ],
            "{at:?}"
        );
    }

    // The start cannot finish the staged generation: a file of its directory is gone.
    let (dir, manager, live) = running(1);
    freeze(&manager, "lab-test", NOW + 10);
    raise_row(&manager, "lab.test", 5);
    drop(live);
    let revision = (manager.generations.current().unwrap().unwrap()).value() + 1;
    crate::command::CRASH_BEFORE.with(|crash| crash.set(Some(crate::command::CrashBefore::Flip)));
    let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        thaw(&manager, "lab-test", NOW + 20, true)
    }));
    crate::command::CRASH_BEFORE.with(|crash| crash.set(None));
    assert!(crashed.is_err());
    drop(manager);
    std::fs::remove_file(
        state_root(&dir)
            .join(crate::generation::DIRECTORY)
            .join(revision.to_string())
            .join("zones/lab-test/records.zone"),
    )
    .unwrap();
    let (manager, live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
    replayed.unwrap();
    assert!(stop_in(&live, "lab-test").unwrap().is_some());
    assert_eq!(
        row(&manager_rows(&manager), "lab.test").map(|row| row.serial),
        Some(Serial::new(6))
    );
    thaw(&manager, "lab-test", NOW + 120, true).unwrap();
    assert_eq!(stop_in(&live, "lab-test"), Some(None));
    assert_eq!(served(&live, "lab-test").0, 7);
    drop(manager);

    // The same, where the bump went to the last serial one frame from H, H + 2^31 - 1 with F = H:
    // the row left there holds the last serial inside the bound, so the start stops the zone with
    // `witness-bound`, and the next thaw is refused with that stop before any write. The stop names
    // the reset, as each `witness-bound` stop does. A reset keeps W, so it does not free this zone,
    // and its way out is not here: the test asserts the stop, not that advice.
    const H: u32 = 1000;
    let (dir, manager, live) = running(H);
    freeze(&manager, "lab-test", NOW + 10);
    raise_row(&manager, "lab.test", H + (1 << 31) - 2);
    drop(live);
    let revision = (manager.generations.current().unwrap().unwrap()).value() + 1;
    crate::command::CRASH_BEFORE.with(|crash| crash.set(Some(crate::command::CrashBefore::Flip)));
    let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        thaw(&manager, "lab-test", NOW + 20, true)
    }));
    crate::command::CRASH_BEFORE.with(|crash| crash.set(None));
    assert!(crashed.is_err());
    drop(manager);
    std::fs::remove_file(
        state_root(&dir)
            .join(crate::generation::DIRECTORY)
            .join(revision.to_string())
            .join("zones/lab-test/records.zone"),
    )
    .unwrap();
    let (manager, live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
    replayed.unwrap();
    assert_eq!(
        row(&manager_rows(&manager), "lab.test").map(|row| row.serial),
        Some(Serial::new(H + (1 << 31) - 1))
    );
    let refusal = thaw(&manager, "lab-test", NOW + 120, true)
        .unwrap_err()
        .to_string();
    assert!(
        refusal.contains("the zone is stopped: witness-bound"),
        "{refusal}"
    );
    assert!(
        stop_in(&live, "lab-test")
            .unwrap()
            .is_some_and(|reason| reason.starts_with("witness-bound"))
    );
    assert_eq!(frames_of(&dir, "lab-test").len(), 1);
}

/// A checkpoint never moves a serial: a zone that waits for its move is refused by hand, and the
/// tick passes over it with no failure kept and its entry one retry wait ahead, to the next due
/// zone, which it checkpoints. Once the move lands, the tick reads the zone again, and a checkpoint
/// by hand lands and writes no row.
#[test]
fn a_zone_that_waits_takes_no_checkpoint_until_its_move() {
    let (_dir, manager, _live) = super::waits::example_waiting(false);
    let id = super::waits::example();
    let running = manager.generations.current().unwrap();
    let refusal = manager
        .zones()
        .checkpoint(
            &id,
            (
                crate::command::tests::by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(NOW + 110),
        )
        .unwrap_err()
        .to_string();
    assert!(
        refusal.contains("a checkpoint cannot move a serial"),
        "{refusal}"
    );
    assert_eq!(manager.generations.current().unwrap(), running);

    // A second zone, `lab-test`, with a journal from a freeze and a thaw, due for the room of the
    // set after the waiting zone: the same tick passes over the first and checkpoints the second.
    super::add_zone(&manager, "lab", 1, NOW + 111);
    freeze(&manager, "lab-test", NOW + 112);
    thaw(&manager, "lab-test", NOW + 113, false).unwrap();
    let lab = super::waits::lab();
    let rows = manager_rows(&manager);
    crate::note_due_for_tests(&manager, &id);
    let head = manager.journal_head(&lab).unwrap();
    manager.note_room(
        &lab,
        state::JournalPlace {
            journal: head.journal,
            sequence: head.sequence,
        },
        std::time::Instant::now(),
    );
    let at = std::time::Instant::now();
    let ticked = manager
        .zones()
        .run_one_due_checkpoint(UnixSeconds::new(NOW + 120), at, false);
    assert!(
        matches!(&ticked, Some((zone, Ok(_))) if *zone == lab),
        "{ticked:?}"
    );
    assert_eq!(
        row(&manager_rows(&manager), "example.test"),
        row(&rows, "example.test")
    );
    {
        let checkpoints = manager.checkpoints.lock().unwrap();
        assert!(!checkpoints.failed.contains_key(&id));
        assert!(checkpoints.due.get(&id).is_some_and(|due| due.since > at));
    }

    let moved = manager
        .witness()
        .run_serial_moves(UnixSeconds::new(NOW + 130));
    assert!(matches!(moved[0].1, MoveOutcome::Moved { .. }), "{moved:?}");
    let after = manager_rows(&manager);
    // After the move, the tick reads the zone again: below its limits, it takes its entry away.
    let later = at + std::time::Duration::from_secs(3_600 * 24);
    assert!(
        manager
            .zones()
            .run_one_due_checkpoint(UnixSeconds::new(NOW + 140), later, false)
            .is_none()
    );
    assert!(!manager.checkpoints.lock().unwrap().due.contains_key(&id));
    let made = manager
        .zones()
        .checkpoint(
            &id,
            (
                crate::command::tests::by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(NOW + 150),
        )
        .unwrap();
    assert!(
        matches!(made, crate::command::Checkpointed::Made(_)),
        "{made:?}"
    );
    assert_eq!(manager_rows(&manager), after);
}
