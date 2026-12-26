//! The commands of the witness at a secondary zone, with the server stopped: `accept` and `raise`
//! read its copy on the disk as the next start reads it, `reset` deletes its row and its copy, and
//! `list` names the copy of each row. Then each stop and each failure of a reset between its row
//! and its copy, and the line of a restore for a secondary.

use dns_proto::Serial;
use settings::zones::ZonemdPolicy;
use zone::copy::Copy;
use zone::zonemd::HashAlgorithm;
use zone_store::secondary_copies::{checked_path, damaged_path, path};

use super::commands::{listed, stopped};
use super::copies::*;
use super::*;
use crate::command::copies::{CheckDone, CheckRefused, CopyLoaded, CopyTransfer, LoadRefused};
use crate::command::witness::command::CopyDeleted;
use crate::command::witness::command::WitnessCommandStop;
use crate::command::witness::hooks::stop_next_witness_command_for_tests;
use crate::command::witness::{RestoreJudgment, WitnessCommandError};

/// The secondary `copy.test` with its copy at serial 5 loaded at `NOW + 200`, so its row holds 5,
/// with no server running.
fn copied() -> tempfile::TempDir {
    let (dir, manager, _live) = secondary();
    load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    dir
}

/// Delete the witness of `dir`, and start at `now`: the start makes it again with the mark of a
/// lost history.
fn lose(dir: &tempfile::TempDir, now: i64) -> (ConfigManager, Arc<Live>) {
    state::testing::witness_dropped(&state_root(dir)).unwrap();
    start(dir, now)
}

/// Whether `secondary.zone` and `secondary.checked` of `copy.test` stand in the state root of
/// `dir`.
fn on_disk(dir: &tempfile::TempDir) -> (bool, bool) {
    let root = state_root(dir);
    (
        path(&root, &copy_id()).exists(),
        checked_path(&root, &copy_id()).exists(),
    )
}

/// The row of `copy.test` in the witness of `dir`.
fn copy_row(dir: &tempfile::TempDir) -> Option<WitnessRow> {
    row(&rows_of(dir), "copy.test").cloned()
}

/// The EXPIRE that the quarantine row of `copy.test` in the witness of `dir` counts, which a
/// command states.
fn stated(dir: &tempfile::TempDir) -> Option<u32> {
    rows_of(dir)
        .quarantine
        .iter()
        .find(|row| row.apex == wire("copy.test"))
        .and_then(|row| row.max_expire)
}

/// What `accept` says of `copy.test`, where it left the zone out.
fn left_out_of(accepted: &crate::command::witness::WitnessAccepted) -> Option<String> {
    accepted
        .left_out
        .iter()
        .find(|(id, _)| id == &copy_id())
        .map(|(_, why)| why.clone())
}

/// `reset` of `copy.test` over `dir` at `now`.
fn reset(
    dir: &tempfile::TempDir,
    now: i64,
) -> Result<crate::command::witness::WitnessCommandDone, WitnessCommandError> {
    stopped(dir)
        .witness()
        .reset_witness("copy.test", "uid:1000", UnixSeconds::new(now))
}

/// After a lost witness, `accept` lifts a secondary whose copy the start would serve: it writes the
/// row of the copy at its serial, with its digest and its expire, and the next start serves the
/// copy. The control: the start before the accept stops the zone with `witness-history-lost`.
/// Break: read the zones of the operator alone in `accept`, and the zone stays stopped.
#[test]
fn accept_after_a_lost_witness_lifts_a_secondary_with_a_copy() {
    let dir = copied();
    let (manager, live) = lose(&dir, NOW + 300);
    let stop = stop_in(&live, "copy-test").unwrap().unwrap();
    assert!(stop.starts_with(STOP_HISTORY_LOST), "{stop}");
    drop(manager);
    let accepted = stopped(&dir)
        .witness()
        .accept_witness(None, "uid:1000", UnixSeconds::new(NOW + 400))
        .unwrap();
    assert_eq!(left_out_of(&accepted), None, "{:?}", accepted.left_out);
    let row = copy_row(&dir).expect("the row of the copy");
    assert_eq!(
        (row.first, row.serial, row.state),
        (Serial::new(5), Serial::new(5), WitnessState::Served)
    );
    assert_eq!(stated(&dir), Some(WEEK));
    let (_manager, live) = start(&dir, NOW + 500);
    assert_eq!(stop_in(&live, "copy-test"), Some(None));
    assert_eq!(served(&live, "copy-test"), (5, row.digest.unwrap()));
}

/// After a lost witness, `accept` leaves out a secondary with no copy, and names the `raise` with
/// the serial of its primary and the largest EXPIRE, and the primary to ask. The control: the
/// primary zone of the same accept is written. Break: give the secondary a row with no copy, and a
/// row appears.
#[test]
fn accept_after_a_lost_witness_leaves_a_secondary_with_no_copy_out() {
    let (dir, manager, _live) = secondary();
    drop(manager);
    let (manager, _live) = lose(&dir, NOW + 300);
    drop(manager);
    let accepted = stopped(&dir)
        .witness()
        .accept_witness(None, "uid:1000", UnixSeconds::new(NOW + 400))
        .unwrap();
    let why = left_out_of(&accepted).expect("copy-test is left out");
    assert!(
        why.starts_with(
            "secondary zone copy-test holds no copy on the disk, so accept has nothing to lift"
        ),
        "{why}"
    );
    assert!(
        why.contains("`tadoru zone witness raise copy.test. <serial> --max-expire <seconds>`")
            && why.contains("`dig soa @192.0.2.53 copy.test.`"),
        "{why}"
    );
    assert_eq!(accepted.exit(), 1);
    assert!(accepted.written.is_some(), "the primary zone is written");
    assert!(copy_row(&dir).is_none());
    assert!(row(&rows_of(&dir), "example.test").is_some());
}

/// `accept` takes the ZONEMD verdict of the start: a copy marked verified that no longer verifies
/// is left out with the move aside that the next start makes, and the command moves no file. The
/// control: the same copy that no build verified is accepted, as the start serves it doubted.
/// Break: read the copy with no verdict, and the damaged copy gets a row.
#[test]
fn accept_leaves_out_a_copy_that_its_verification_shows_damaged() {
    for marked in [true, false] {
        let (dir, manager, _live) = secondary();
        drop(manager);
        let (manager, _live) = lose(&dir, NOW + 300);
        drop(manager);
        let copy = super::copy_zonemd::digested("", HashAlgorithm::Sha384, false);
        let mark = match marked {
            true => super::copy_zonemd::verified(HashAlgorithm::Sha384),
            false => zone::copy::CopyMark::Off,
        };
        copy_left_marked(&state_root(&dir), &copy_id(), &copy, NOW + 350, mark);
        let accepted = stopped(&dir)
            .witness()
            .accept_witness(None, "uid:1000", UnixSeconds::new(NOW + 400))
            .unwrap();
        match marked {
            true => {
                let why = left_out_of(&accepted).expect("the damaged copy is left out");
                assert!(
                    why.contains(
                        "holds a copy at serial 5 that fails its ZONEMD verification, though its \
                         load verified it"
                    ) && why.contains("secondary.zone.damaged"),
                    "{why}"
                );
                assert!(copy_row(&dir).is_none());
            }
            false => {
                assert_eq!(left_out_of(&accepted), None);
                assert_eq!(copy_row(&dir).map(|row| row.serial), Some(Serial::new(5)));
            }
        }
        assert!(on_disk(&dir).0, "{marked}");
        assert!(!damaged_path(&state_root(&dir), &copy_id()).exists());
    }
}

/// A fenced row of a secondary is read in the words of a secondary: a copy at the row with its
/// digest lifts the fence, and a copy behind the row is left out with the move of the primary or
/// the reset that deletes the row and the copy. Break: judge the copy as a zone of the operator,
/// and the words name a raise, which a copy never passes.
#[test]
fn accept_of_a_fenced_row_reads_the_copy_in_the_words_of_a_secondary() {
    for fenced_at in [5, 7] {
        let dir = copied();
        {
            let store = state::testing::witness(&state_root(&dir)).unwrap();
            let mut held = copy_row(&dir).unwrap();
            held.state = WitnessState::Fenced;
            held.serial = Serial::new(fenced_at);
            store.write_row_as_is(&held).unwrap();
        }
        let accepted = stopped(&dir)
            .witness()
            .accept_witness(None, "uid:1000", UnixSeconds::new(NOW + 400))
            .unwrap();
        let state = copy_row(&dir).unwrap().state;
        match fenced_at {
            5 => {
                assert_eq!(left_out_of(&accepted), None);
                assert_eq!(state, WitnessState::Served);
            }
            _ => {
                let why = left_out_of(&accepted).expect("the copy behind is left out");
                assert!(
                    why.contains(
                        "the copy of secondary zone copy-test holds serial 5, and copy.test. \
                         served serial 7, ahead of it: its primary went back"
                    ) && why.contains(
                        "run `tadoru zone witness reset copy.test.`, which deletes the row and \
                         the copy"
                    ),
                    "{why}"
                );
                assert!(!why.contains("witness raise"), "{why}");
                assert_eq!(state, WitnessState::Fenced);
            }
        }
    }
}

/// The expire that `accept` and `raise` state for a copy is the one that the load and the start
/// count: the EXPIRE of its SOA, or the time from its transfer to the deadline of its load, where
/// that is longer, as the quarantine row counts it. Break: state the EXPIRE of the SOA alone, and
/// the second case states a week.
#[test]
fn accept_and_raise_state_the_expire_of_the_copy() {
    for (soa, deadline) in [(2 * WEEK, WEEK), (WEEK, 3 * WEEK)] {
        for raise in [false, true] {
            let (dir, manager, _live) = secondary();
            drop(manager);
            let (manager, _live) = lose(&dir, NOW + 300);
            drop(manager);
            let copy = copy_expiring(5, soa, "");
            copy_left_until(
                &state_root(&dir),
                &copy_id(),
                &copy,
                (NOW + 350, NOW + 350 + i64::from(deadline)),
                zone::copy::CopyMark::Off,
            );
            let manager = stopped(&dir);
            let witness = manager.witness();
            match raise {
                true => {
                    witness
                        .raise_witness(
                            "copy.test",
                            Serial::new(9),
                            None,
                            None,
                            "uid:1000",
                            UnixSeconds::new(NOW + 400),
                        )
                        .unwrap();
                }
                false => {
                    witness
                        .accept_witness(None, "uid:1000", UnixSeconds::new(NOW + 400))
                        .unwrap();
                }
            }
            assert!(copy_row(&dir).is_some(), "{soa} {deadline} {raise}");
            assert_eq!(
                stated(&dir),
                Some(soa.max(deadline)),
                "{soa} {deadline} {raise}"
            );
        }
    }
}

/// After a lost witness, a `raise` to the serial that the primary serves takes the expire of the
/// copy on the disk, and the copy of the primary at that serial then loads and gives the row its
/// digest. A copy behind the raise is refused, and one ahead of it loads. Break: let the raise of a
/// secondary write the digest of the old copy, and the copy at the serial of the raise is refused.
#[test]
fn raise_at_the_serial_of_the_primary_lets_its_copy_load() {
    let dir = copied();
    let (manager, _live) = lose(&dir, NOW + 300);
    drop(manager);
    stopped(&dir)
        .witness()
        .raise_witness(
            "copy.test",
            Serial::new(9),
            None,
            None,
            "uid:1000",
            UnixSeconds::new(NOW + 400),
        )
        .unwrap();
    let raised = copy_row(&dir).unwrap();
    assert_eq!(
        (raised.first, raised.serial, raised.digest),
        (Serial::new(9), Serial::new(9), None)
    );
    assert_eq!(stated(&dir), Some(WEEK));
    let (manager, live) = start(&dir, NOW + 500);
    assert!(load(&manager, copy_of(8, ""), NOW + 600).is_err());
    load(&manager, copy_of(9, ""), NOW + 700).unwrap();
    assert_eq!(stop_in(&live, "copy-test"), Some(None));
    assert_eq!(
        held_row(&manager).and_then(|row| row.digest),
        Some(served(&live, "copy-test").1)
    );
    load(&manager, copy_of(10, ""), NOW + 800).unwrap();
    assert_eq!(
        held_row(&manager).map(|row| (row.first, row.serial)),
        Some((Serial::new(9), Serial::new(10)))
    );
}

/// `reset` of a secondary deletes its row and keeps its quarantine row, and deletes its copy and
/// its check, so the next start serves no old copy, and a copy of the primary at a lower serial
/// starts a new history. The control: with no reset, that copy is refused. Breaks: give the
/// secondary `Reset` in place of `Forget`, and the row stays at 5; keep the copy, and the start
/// writes its row at 5 again.
#[test]
fn reset_of_a_secondary_deletes_its_row_and_its_copy_so_a_new_history_starts() {
    for reset_first in [true, false] {
        let dir = copied();
        assert_eq!(on_disk(&dir), (true, true));
        if reset_first {
            let done = reset(&dir, NOW + 300).unwrap();
            assert!(
                matches!(
                    done.copy.as_ref().map(|copy| &copy.deleted),
                    Some(CopyDeleted::Gone(true))
                ),
                "{done:?}"
            );
            assert!(done.command.is_some());
            assert_eq!(done.exit(), 0);
            let lines = done.lines().join("\n");
            assert!(
                lines.contains("the copy of secondary zone copy-test on the disk is deleted"),
                "{lines}"
            );
            assert!(copy_row(&dir).is_none());
            assert!(
                rows_of(&dir)
                    .quarantine
                    .iter()
                    .any(|row| row.apex == wire("copy.test"))
            );
            assert_eq!(on_disk(&dir), (false, false));
        }
        let (manager, live) = start(&dir, NOW + 400);
        let loaded = load(&manager, copy_of(2, ""), NOW + 500);
        match reset_first {
            true => {
                loaded.unwrap();
                assert_eq!(stop_in(&live, "copy-test"), Some(None));
                assert_eq!(
                    held_row(&manager).map(|row| (row.first, row.serial)),
                    Some((Serial::new(2), Serial::new(2)))
                );
            }
            false => assert!(loaded.is_err()),
        }
    }
}

/// Each stop and each failure of a reset at a secondary between its row and its copy ends with the
/// copy deleted, or with the words of a reset again, which deletes it: a step 2 that commits and
/// reports a failure deletes the copy all the same; one that fails before its commit leaves the
/// row and the copy, and a reset again forgets and deletes both; a crash after step 2 or before the
/// delete, and a delete that fails, leave the copy with no row, and a reset again with no row
/// deletes it, here after the deadline of the copy. Each ends with a new history. Breaks: return
/// early on the error of step 2, and the first case keeps its copy; refuse a reset with no row, and
/// the retries stay stuck.
#[test]
fn every_outcome_of_a_reset_at_a_secondary_ends_with_its_copy_deleted() {
    let later = NOW + 3 * i64::from(WEEK);
    for stop in [
        WitnessCommandStop::StepTwoFailsAfterCommit,
        WitnessCommandStop::StepTwoFails,
        WitnessCommandStop::AfterStepTwo,
        WitnessCommandStop::BeforeCopyCleanup,
        WitnessCommandStop::CopyCleanupFails,
    ] {
        let dir = copied();
        stop_next_witness_command_for_tests(stop);
        let first = reset(&dir, NOW + 300);
        let (kept, row_stands) = (on_disk(&dir).0, copy_row(&dir).is_some());
        match stop {
            WitnessCommandStop::StepTwoFailsAfterCommit => {
                match &first {
                    Err(WitnessCommandError::StepTwo {
                        settled: Some(AuditState::Applied),
                        copy: Some(copy),
                        ..
                    }) => assert!(matches!(copy.deleted, CopyDeleted::Gone(true))),
                    other => panic!("{other:?}"),
                }
                let said = first.unwrap_err().to_string();
                assert!(said.contains("on the disk is deleted"), "{said}");
                assert!(!kept && !row_stands);
            }
            WitnessCommandStop::StepTwoFails => {
                assert!(
                    matches!(
                        &first,
                        Err(WitnessCommandError::StepTwo {
                            settled: Some(AuditState::Failed),
                            copy: None,
                            ..
                        })
                    ),
                    "{first:?}"
                );
                assert!(kept && row_stands);
            }
            WitnessCommandStop::CopyCleanupFails => {
                let done = first.unwrap();
                assert!(matches!(
                    done.copy.as_ref().map(|copy| &copy.deleted),
                    Some(CopyDeleted::Failed(_))
                ));
                assert_eq!(done.exit(), 1);
                let lines = done.lines().join("\n");
                assert!(
                    lines.contains("could not be deleted")
                        && lines.contains(
                            "Run `tadoru zone witness reset copy.test.` again before you start \
                             the server"
                        ),
                    "{lines}"
                );
                assert!(kept && !row_stands);
            }
            _ => {
                let said = first.unwrap_err().to_string();
                assert!(said.contains("the test stops the command"), "{said}");
                assert!(kept && !row_stands, "{stop:?}");
            }
        }
        let again = reset(&dir, later);
        match stop {
            // Nothing is left to delete, and three weeks on the quarantine row of the reset is
            // past its deadline, so nothing says that a reset ran: the reset again refuses.
            WitnessCommandStop::StepTwoFailsAfterCommit => {
                let said = again.unwrap_err().to_string();
                assert!(said.contains("holds no row of copy.test."), "{said}");
            }
            _ => {
                let again = again.unwrap_or_else(|error| panic!("{stop:?}: {error}"));
                assert_eq!(
                    again.command.is_some(),
                    stop == WitnessCommandStop::StepTwoFails,
                    "{stop:?}"
                );
                assert!(matches!(
                    again.copy.as_ref().map(|copy| &copy.deleted),
                    Some(CopyDeleted::Gone(true))
                ));
                assert_eq!(again.exit(), 0);
            }
        }
        assert_eq!(on_disk(&dir), (false, false), "{stop:?}");
        assert!(copy_row(&dir).is_none(), "{stop:?}");
        let (manager, _live) = start(&dir, later + 100);
        load(&manager, copy_of(2, ""), later + 200).unwrap_or_else(|error| panic!("{error:?}"));
    }
}

/// After a lost witness, `reset` of a secondary with no row deletes its copy, writes no audit row,
/// and prints the raise with the largest EXPIRE as `--max-expire <seconds>`, with the primary to
/// ask. A reset again finds nothing to delete and names the same raise. The printed raise, given
/// the serial of the primary and the expire, lets the next copy load. Break: name the raise with no
/// `--max-expire`, which `raise` refuses at a secondary with no copy.
#[test]
fn a_reset_after_a_lost_witness_deletes_the_copy_and_prints_a_raise_that_loads() {
    let dir = copied();
    let (manager, _live) = lose(&dir, NOW + 300);
    drop(manager);
    let audits = |dir: &tempfile::TempDir| {
        ControlStore::open(&state_root(dir))
            .unwrap()
            .audit(UnixSeconds::new(0), 100)
            .unwrap()
            .len()
    };
    let before = audits(&dir);
    let done = reset(&dir, NOW + 400).unwrap();
    assert!(done.command.is_none() && done.rows.is_empty(), "{done:?}");
    assert!(matches!(
        done.copy.as_ref().map(|copy| &copy.deleted),
        Some(CopyDeleted::Gone(true))
    ));
    assert_eq!(audits(&dir), before);
    assert_eq!(on_disk(&dir), (false, false));
    let printed = done.lines().join("\n");
    assert!(
        printed.contains("`dig soa @192.0.2.53 copy.test.`"),
        "{printed}"
    );
    let raise = |text: &str| -> Vec<String> {
        let start = text.find("`tadoru zone witness raise ").expect(text);
        let rest = &text[start + 1..];
        rest[..rest.find('`').unwrap()]
            .split_whitespace()
            .map(str::to_owned)
            .collect()
    };
    let words = raise(&printed);
    assert_eq!(
        words,
        [
            "tadoru",
            "zone",
            "witness",
            "raise",
            "copy.test.",
            "<serial>",
            "--max-expire",
            "<seconds>"
        ],
        "{printed}"
    );
    let refused = reset(&dir, NOW + 450).unwrap_err().to_string();
    assert_eq!(raise(&refused), words, "{refused}");

    stopped(&dir)
        .witness()
        .raise_witness(
            &words[4],
            Serial::new(9),
            Some(WEEK),
            None,
            "uid:1000",
            UnixSeconds::new(NOW + 500),
        )
        .unwrap();
    let (manager, live) = start(&dir, NOW + 600);
    load(&manager, copy_of(9, ""), NOW + 700).unwrap();
    assert_eq!(stop_in(&live, "copy-test"), Some(None));
    assert_eq!(
        held_row(&manager).map(|row| (row.serial, row.max_expire)),
        Some((Serial::new(9), Some(WEEK)))
    );
}

/// `list` names the copy of each row of a secondary: its serial, or why it has none, and a line
/// where the running revision does not read. The control: the row of the primary names no copy.
/// Break: read the copies of the zones that the rows name by their ids, and the row of the copy
/// names none.
#[test]
fn list_names_the_copy_of_each_row_of_a_secondary() {
    let dir = copied();
    let lines = listed(&dir).unwrap().lines();
    let line_of = |lines: &[String], apex: &str| {
        lines
            .iter()
            .find(|line| line.starts_with(apex))
            .cloned()
            .unwrap_or_else(|| panic!("{lines:#?}"))
    };
    let copy = line_of(&lines, "copy.test.:");
    assert!(
        copy.contains(", secondary zone copy-test, its copy holds serial 5"),
        "{copy}"
    );
    assert!(!line_of(&lines, "example.test.:").contains("secondary zone"));

    std::fs::remove_file(path(&state_root(&dir), &copy_id())).unwrap();
    let lines = listed(&dir).unwrap().lines();
    let copy = line_of(&lines, "copy.test.:");
    assert!(
        copy.contains(", secondary zone copy-test holds no copy on the disk"),
        "{copy}"
    );

    std::fs::write(
        state_root(&dir).join("generations/current"),
        "not a revision",
    )
    .unwrap();
    let lines = listed(&dir).unwrap().lines();
    assert!(!line_of(&lines, "copy.test.:").contains("secondary zone"));
    assert!(
        lines
            .iter()
            .any(|line| line.starts_with("the copies of the secondary zones were not read")),
        "{lines:#?}"
    );
}

/// The preview of a restore names each secondary zone of the revision that it puts back: it
/// serves nothing after the start until it transfers again. The control: the primary zone of the
/// same revision has no such line. Break: judge a secondary as a primary.
#[test]
fn a_restore_names_each_secondary_that_transfers_again() {
    let (_dir, manager, _live) = secondary();
    let revision = manager.generations.current().unwrap().unwrap();
    let restored = manager.snapshot_of(revision).unwrap();
    let lines: Vec<String> = RestoreJudgment::transfers_again(&restored)
        .iter()
        .map(RestoreJudgment::line)
        .collect();
    assert_eq!(
        lines,
        [
            "zone copy-test (copy.test.) is a secondary zone, and an archive holds no copy, so \
             after the start it serves nothing until it transfers again from its primaries"
        ]
    );
}

/// A reset whose step 2 commits and reports a failure, and whose settle fails too, proves nothing:
/// it keeps the copy, and says that its delete is owed, with the reset again. The reset again
/// settles the command first, finds no row, and deletes the copy alone. Breaks: delete the copy
/// where nothing proves that the row went, and the copy is gone after the first reset; drop the
/// owed delete from the error, and its line is missing.
#[test]
fn a_reset_that_nothing_proves_keeps_the_copy_until_a_reset_again() {
    let dir = copied();
    stop_next_witness_command_for_tests(WitnessCommandStop::StepTwoAndItsSettleFail);
    let first = reset(&dir, NOW + 300);
    match &first {
        Err(WitnessCommandError::StepTwo {
            settled: None,
            copy: Some(copy),
            ..
        }) => assert!(matches!(copy.deleted, CopyDeleted::Owed), "{copy:?}"),
        other => panic!("{other:?}"),
    }
    let said = first.unwrap_err().to_string();
    assert!(
        said.contains("the copy of secondary zone copy-test on the disk is not deleted yet")
            && said.contains("Run `tadoru zone witness reset copy.test.` again before you start"),
        "{said}"
    );
    assert_eq!(on_disk(&dir), (true, true));
    let again = reset(&dir, NOW + 400).unwrap();
    assert!(!again.settled.is_empty(), "the reset again settles first");
    assert!(again.command.is_none(), "{again:?}");
    assert!(matches!(
        again.copy.as_ref().map(|copy| &copy.deleted),
        Some(CopyDeleted::Gone(true))
    ));
    assert_eq!(on_disk(&dir), (false, false));
    assert!(copy_row(&dir).is_none());
}

/// A reset at a secondary whose copy is a directory moves it aside and ends, so a reset again is
/// not needed. Break: delete a directory at the copy as a file, and each reset fails.
#[test]
fn a_reset_moves_a_directory_at_the_copy_aside() {
    let dir = copied();
    let copy = path(&state_root(&dir), &copy_id());
    std::fs::remove_file(&copy).unwrap();
    std::fs::create_dir(&copy).unwrap();
    let done = reset(&dir, NOW + 300).unwrap();
    assert!(matches!(
        done.copy.as_ref().map(|copy| &copy.deleted),
        Some(CopyDeleted::Gone(true))
    ));
    assert_eq!(done.exit(), 0);
    assert!(copy.with_extension("zone.aside").is_dir());
    assert_eq!(on_disk(&dir), (false, false));
}

/// The judgment of a restore names no serial of a secondary, with a row at its apex and with none:
/// the restore deletes its copy, and the zone transfers again. Its one line is the one of
/// [`RestoreJudgment::transfers_again`]. Break: judge a secondary with no copy as a zone of files,
/// and the case with a row gives a judgment.
#[test]
fn the_judgment_of_a_restore_names_no_serial_of_a_secondary() {
    let (_dir, manager, _live) = secondary();
    let revision = manager.generations.current().unwrap().unwrap();
    let restored = manager.snapshot_of(revision).unwrap();
    for with_row in [true, false] {
        let mut rows = std::collections::BTreeMap::new();
        if with_row {
            rows.insert(
                wire("copy.test"),
                crate::command::witness::RestoredRow {
                    content: state::WitnessContent {
                        first: Serial::new(9),
                        serial: Serial::new(9),
                        digest: None,
                        digest_version: zone::ContentDigest::VERSION,
                        state: WitnessState::Served,
                    },
                    spent_at: None,
                },
            );
        }
        let preflight = crate::WitnessPreflight {
            signing: None,
            here: crate::WitnessHereKind::Absent,
            settled: Vec::new(),
            merge: None,
            witnessed: true,
            lost: false,
            lost_cause: None,
            rows,
            past_bound: std::collections::BTreeMap::new(),
            dry_run: false,
        };
        let judged = crate::restore_judgments(&restored, &preflight, UnixSeconds::new(NOW + 200));
        assert!(
            judged.iter().all(|judged| judged.zone != copy_id()),
            "{with_row}: {judged:?}"
        );
    }
    assert_eq!(RestoreJudgment::transfers_again(&restored).len(), 1);
}

/// A reset whose delete failed after the files went, as where the sync of their directory failed,
/// finds no copy at its run again. With the quarantine row of the reset before, it ends with the
/// line of a copy that is gone and exits 0, as its sync made the deletes durable. Break: refuse
/// it as an apex with no row, and the way out of the line before is a dead end.
#[test]
fn a_reset_again_after_the_files_went_ends_with_the_line_of_a_gone_copy() {
    let dir = copied();
    stop_next_witness_command_for_tests(WitnessCommandStop::CopyCleanupFails);
    assert_eq!(reset(&dir, NOW + 300).unwrap().exit(), 1);
    let copy = path(&state_root(&dir), &copy_id());
    std::fs::remove_file(&copy).unwrap();
    std::fs::remove_file(copy.with_file_name(zone_store::secondary_copies::CHECKED)).unwrap();
    let again = reset(&dir, NOW + 400).unwrap();
    assert!(again.command.is_none());
    assert!(matches!(
        again.copy.as_ref().map(|copy| &copy.deleted),
        Some(CopyDeleted::Gone(false))
    ));
    assert_eq!(again.exit(), 0);
    let lines = again.lines().join("\n");
    assert!(lines.contains("holds no copy on the disk"), "{lines}");
}

/// The tests of a mount run in a child of this test binary, as root of a user and mount namespace
/// of its own, where it may mount. They skip where this user makes no such namespace.
#[cfg(target_os = "linux")]
mod mounts {
    use std::path::Path;
    use std::process::Command;

    use super::*;

    /// The variable that names the mark of a child, and tells it that it is the child.
    const MARK: &str = "TADORU_WITNESS_NAMESPACE_MARK";

    /// Run `check` in a child of this test binary, as root of a user and mount namespace of its
    /// own, where `test` is the full name of the test that calls this. A child that ran no test
    /// fails the parent.
    fn in_a_namespace(test: &str, check: impl FnOnce()) {
        if let Some(mark) = std::env::var_os(MARK) {
            check();
            std::fs::write(mark, "ran\n").unwrap();
            return;
        }
        let works = Command::new("unshare")
            .args(["-Urm", "true"])
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|status| status.success());
        if !works {
            eprintln!("skipped: this user makes no user and mount namespace of its own");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let mark = dir.path().join("mark");
        let status = Command::new("unshare")
            .arg("-Urm")
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", test, "--test-threads", "1", "--quiet"])
            .env(MARK, &mark)
            .status()
            .unwrap();
        assert!(status.success(), "the child said {status}");
        assert!(mark.exists(), "the child ran no test");
    }

    /// Mount `source` over `target`, in the namespace of the child.
    fn bind(source: &Path, target: &Path) {
        let status = Command::new("mount")
            .arg("--bind")
            .arg(source)
            .arg(target)
            .status()
            .unwrap();
        assert!(
            status.success(),
            "mount over {}: {status}",
            target.display()
        );
    }

    /// Unmount `target`, so that the drop of its directory deletes no file of the other node.
    fn unmount(target: &Path) {
        let status = Command::new("umount").arg(target).status().unwrap();
        assert!(status.success(), "umount {}: {status}", target.display());
    }

    /// The serial of the copy of `copy.test` that the plain read finds under `root`.
    fn plain_serial(root: &Path) -> Option<u32> {
        zone_store::secondary_copies::read(
            root,
            &copy_id(),
            &copy_apex(),
            zone::copy::Signer::Refused,
        )
        .unwrap()
        .map(|stored| stored.copy().zone().soa().serial.value())
    }

    /// The copy of another node, bind-mounted at the directory of the zone, is read as the start
    /// reads it, so that a command writes and shows nothing of it: `accept` after a lost witness
    /// leaves the zone out, with the mount and the `raise` of a secondary with no copy, and writes
    /// no row, and `list` shows no serial of the copy there. The control: the plain read under the
    /// same mount finds the copy of the other node at serial 9. Break: read the copy in `accept` or
    /// in `list` by the plain read, and the row or the line takes serial 9.
    #[test]
    fn a_mount_at_a_zone_gives_a_command_no_copy() {
        in_a_namespace(
            "command::witness::tests::copy_commands::mounts::a_mount_at_a_zone_gives_a_command_no_copy",
            || {
                let (other, manager, _live) = secondary();
                load(&manager, copy_of(9, ""), NOW + 200).unwrap();
                drop(manager);
                let source = path(&state_root(&other), &copy_id())
                    .parent()
                    .unwrap()
                    .to_path_buf();

                let dir = copied();
                let (manager, _live) = lose(&dir, NOW + 300);
                drop(manager);
                let target = path(&state_root(&dir), &copy_id())
                    .parent()
                    .unwrap()
                    .to_path_buf();
                bind(&source, &target);
                assert_eq!(plain_serial(&state_root(&dir)), Some(9));
                let accepted = stopped(&dir)
                    .witness()
                    .accept_witness(None, "uid:1000", UnixSeconds::new(NOW + 400))
                    .unwrap();
                let why = left_out_of(&accepted).expect("copy-test is left out");
                assert!(
                    why.starts_with("secondary zone copy-test holds a copy that does not read: ")
                        && why.contains("is a mount point")
                        && why.contains("so accept has nothing to lift")
                        && why.contains(
                            "`tadoru zone witness raise copy.test. <serial> --max-expire <seconds>`"
                        ),
                    "{why}"
                );
                assert_eq!(accepted.exit(), 1);
                assert!(copy_row(&dir).is_none(), "{:?}", copy_row(&dir));
                unmount(&target);

                let listed_dir = copied();
                let target = path(&state_root(&listed_dir), &copy_id())
                    .parent()
                    .unwrap()
                    .to_path_buf();
                bind(&source, &target);
                assert_eq!(plain_serial(&state_root(&listed_dir)), Some(9));
                let lines = listed(&listed_dir).unwrap().lines();
                let copy = lines
                    .iter()
                    .find(|line| line.starts_with("copy.test.:"))
                    .unwrap_or_else(|| panic!("{lines:#?}"));
                assert!(
                    copy.contains(", secondary zone copy-test holds a copy that does not read: ")
                        && copy.contains("is a mount point")
                        && !copy.contains("serial 9"),
                    "{copy}"
                );
                unmount(&target);
                assert_eq!(plain_serial(&state_root(&other)), Some(9));
            },
        );
    }
}

/// A node whose secondary `copy.test` is of the kind `kind` with a signed copy at serial 6 on the
/// disk, over the row at 5 of an older copy, with no server running since the copy came. The
/// witness is lost where `lost` says so.
fn signed_left(kind: &str, lost: bool) -> tempfile::TempDir {
    signed_left_under(kind, ZonemdPolicy::Verify, lost)
}

/// [`signed_left`] with `zonemd` in the file of the zone.
fn signed_left_under(kind: &str, zonemd: ZonemdPolicy, lost: bool) -> tempfile::TempDir {
    let (dir, manager, _live) = secondary();
    load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    let names = match kind {
        "secondary" => "",
        _ => "member_names = [\"partner.example\"]\n",
    };
    let head = "name = \"copy.test\"\nprimaries = [\"192.0.2.53\"]\n";
    let policy = format!("zonemd = \"{zonemd:?}\"\n").to_lowercase();
    let meta = Payload::ReplaceFile {
        path: std::path::PathBuf::from("zones/copy-test/zone.toml"),
        content: format!("kind = \"{kind}\"\n{head}{policy}{names}"),
    };
    generation(&manager, "kind", meta, NOW + 250);
    drop(manager);
    if lost {
        drop(lose(&dir, NOW + 300));
    }
    let left = (NOW + 350, false);
    copy_left(&state_root(&dir), &copy_id(), &signed_at(6), left);
    dir
}

/// The signed copy of `copy.test` at `serial`.
fn signed_at(serial: u32) -> Copy {
    let plain = copy_of(serial, "");
    let chain = [zone::fixtures::CopyChain::Nsec];
    let records = zone::fixtures::signed_copy(plain.zone(), &chain, 1);
    Copy::whole_signed(copy_id(), copy_apex(), records).unwrap()
}

/// A signed copy on the disk that no start touched, as each reader of it says. The copy of a
/// secondary reads as each other copy: `list` names its serial, `accept` writes its row, `raise`
/// with no `--max-expire` takes the expire of it, and a start serves it with its signatures. A
/// catalog zone takes none: `list` and `accept` name a copy that does not read, `raise` is refused,
/// none of them writes a row or moves the file, and a start sets the file aside. Breaks: one of the
/// readers with the rule of the other role.
#[test]
fn each_command_and_a_start_judge_a_signed_copy_by_the_kind_of_its_zone() {
    for (kind, takes) in [("secondary", true), ("secondary_catalog", false)] {
        let unread = "holds a copy that does not read";
        let stands = |dir: &tempfile::TempDir| {
            assert!(on_disk(dir).0, "{kind}");
            assert!(!damaged_path(&state_root(dir), &copy_id()).exists());
        };

        let dir = signed_left(kind, false);
        let lines = listed(&dir).unwrap().lines();
        let line = lines.iter().find(|line| line.starts_with("copy.test.:"));
        assert_eq!(line.unwrap().contains(unread), !takes, "{kind}: {line:?}");
        stands(&dir);

        let dir = signed_left(kind, true);
        let accepted = stopped(&dir)
            .witness()
            .accept_witness(None, "uid:1000", UnixSeconds::new(NOW + 400))
            .unwrap();
        let why = left_out_of(&accepted);
        assert_eq!(why.is_none(), takes, "{kind}: {why:?}");
        assert!(why.is_none_or(|why| why.contains(unread)), "{kind}");
        let row = copy_row(&dir).map(|row| row.serial.value());
        assert_eq!(row, takes.then_some(6), "{kind}");
        stands(&dir);

        let dir = signed_left(kind, true);
        let raised = stopped(&dir).witness().raise_witness(
            "copy.test",
            Serial::new(9),
            None,
            None,
            "uid:1000",
            UnixSeconds::new(NOW + 400),
        );
        assert_eq!(raised.is_ok(), takes, "{kind}: {raised:?}");
        let row = copy_row(&dir).map(|row| row.serial.value());
        assert_eq!(row, takes.then_some(9), "{kind}");
        stands(&dir);

        let dir = signed_left(kind, false);
        let (manager, live) = start(&dir, NOW + 400);
        let row = held_row(&manager).map(|row| row.serial.value());
        match takes {
            true => {
                assert_eq!(standing(&manager, &live).0, Some((6, None)));
                let held = manager.zones().held_copy(&copy_id()).unwrap();
                assert!(held.copy().zone().signed().is_some());
                assert_eq!(row, Some(6));
                stands(&dir);
            }
            false => {
                let unloaded = Some(Some(String::from(zone::Zone::UNLOADED)));
                assert_eq!(stop_in(&live, "copy-test"), unloaded);
                assert!(manager.zones().held_copy(&copy_id()).is_none());
                assert!(!on_disk(&dir).0);
                assert!(damaged_path(&state_root(&dir), &copy_id()).exists());
                assert_eq!(row, Some(5));
            }
        }
    }
}

/// A start over `dir` that cannot read the settings of `copy.test`, whose file reads again once the
/// start is done.
fn start_unread(dir: &tempfile::TempDir) -> (ConfigManager, Arc<Live>) {
    let mut kept = None;
    let (manager, live) = start_between(dir, NOW + 400, |manager, snapshot| {
        let path = manager
            .generations
            .directory(snapshot.revision)
            .join("zones/copy-test/zone.toml");
        kept = Some((path.clone(), std::fs::read(&path).unwrap()));
        std::fs::write(&path, "name = \"copy.test\"\n").unwrap();
    });
    let (path, bytes) = kept.unwrap();
    std::fs::write(path, bytes).unwrap();
    (manager, live)
}

/// Settings that do not read at a start say no role, so the signed copy stays stopped and its file
/// stays in its place. Once they read, a check at the same serial changes nothing where the parent
/// has a say: not the stop, nor the deadline, nor `secondary.checked`. A whole transfer at that
/// serial serves the copy of a secondary again. With `zonemd = "off"` nothing is checked on either
/// path, so the check serves it again too. A catalog zone refuses both under each value. Breaks: a
/// role that is not known read as a catalog, which sets the file aside; a check that brings a
/// stopped signed copy back under `verify`, or that does not under `off`; and a check of a catalog
/// that asks for the kind of its copy behind the value of `zonemd`.
#[test]
fn a_signed_copy_whose_settings_do_not_read_comes_back_by_a_transfer() {
    let (secondary, catalog) = ("secondary", "secondary_catalog");
    let (verify, off) = (ZonemdPolicy::Verify, ZonemdPolicy::Off);
    for (kind, zonemd) in [
        (secondary, verify),
        (secondary, off),
        (catalog, verify),
        (catalog, off),
    ] {
        let case = format!("{kind}, {zonemd:?}");
        let takes = kind == secondary;
        let dir = signed_left_under(kind, zonemd, false);
        let (manager, live) = start_unread(&dir);
        let unread = crate::command::copies::STOP_SETTINGS_UNREAD;
        let is_stopped = |serial| {
            let zone = standing(&manager, &live).0.unwrap();
            assert_eq!(zone.0, serial, "{case}");
            assert!(zone.1.is_some_and(|stop| stop.starts_with(unread)));
        };
        is_stopped(6);
        assert!(!damaged_path(&state_root(&dir), &copy_id()).exists());

        let check = crate::command::copies::CheckAsk {
            serial: Serial::new(6),
            from: primary(),
            at: at(NOW + 500),
            ask: crate::command::copies::CopyAsk {
                catalog: !takes,
                ..super::copy_committed::ask_of(&manager, &live, None)
            },
            zonemd,
        };
        let held = || manager.zones().held_copy(&copy_id()).unwrap();
        let (before, deadline) = (standing(&manager, &live), held().deadline().at());
        let checked = manager
            .zones()
            .checked_asked(&copy_id(), &check, || UnixSeconds::new(NOW + 500));
        if takes && zonemd == off {
            assert!(
                matches!(&checked, Ok(done) if matches!(done.done(), CheckDone::ServesAgain)),
                "{case}: {checked:?}"
            );
            assert_eq!(standing(&manager, &live).0, Some((6, None)));
            assert!(held().copy().zone().signed().is_some());
            assert_ne!(held().deadline().at(), deadline);
            continue;
        }
        let refused = match checked {
            Err(CheckRefused::Refused(LoadRefused::ParentUnasked)) => takes,
            Err(CheckRefused::Refused(LoadRefused::SignedCatalog)) => !takes,
            other => panic!("{case}: {other:?}"),
        };
        assert!(refused, "{case}");
        assert_eq!(standing(&manager, &live), before, "{case}");
        assert_eq!(held().deadline().at(), deadline, "{case}");

        let same = Copy::clone(held().copy());
        let mut load = load_from(&manager, same, primary(), CopyTransfer::Whole, NOW + 600);
        load.zonemd = zonemd;
        let loaded = manager.zones().load_copy(load, UnixSeconds::new(NOW + 600));
        match takes {
            true => {
                assert!(loaded.is_ok(), "{loaded:?}");
                assert_eq!(standing(&manager, &live).0, Some((6, None)));
            }
            false => {
                assert!(matches!(loaded, Err(LoadRefused::SignedCatalog)));
                is_stopped(6);
            }
        }
    }
}

/// With `zonemd = "off"`, the differences to a newer serial load on a signed copy that the start
/// stopped because its settings did not read, as they load on the copy of a start that read them.
/// The two then stand the same. Break: a load of differences that asks for the stop of its base.
#[test]
fn differences_load_on_a_stopped_signed_copy_with_no_check() {
    let stands = [false, true].map(|reads| {
        let dir = signed_left_under("secondary", ZonemdPolicy::Off, false);
        let (manager, live) = match reads {
            true => start(&dir, NOW + 400),
            false => start_unread(&dir),
        };
        let (serial, stop) = standing(&manager, &live).0.unwrap();
        assert_eq!((serial, stop.is_none()), (6, reads));

        let owners = CopyTransfer::Incremental {
            owners: vec![copy_apex()],
        };
        let mut load = load_from(&manager, signed_at(7), primary(), owners, NOW + 600);
        load.zonemd = ZonemdPolicy::Off;
        let ask = super::copy_committed::ask_of(&manager, &live, None);
        let loaded = manager
            .zones()
            .load_copy_asked(load, &ask, UnixSeconds::new(NOW + 600))
            .unwrap();
        assert!(matches!(loaded.done(), CopyLoaded::Served { .. }));
        assert!(loaded.held().copy().zone().signed().is_some());
        let stands = standing(&manager, &live);
        assert_eq!(stands.0, Some((7, None)));
        (stands, loaded.held().deadline().at())
    });
    assert_eq!(stands[0], stands[1]);
}
