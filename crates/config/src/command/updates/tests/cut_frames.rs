//! The cut of a journal whose kept frames the writer of today would not write: a point past the
//! highest sequence that the ledger records (`10-dynamic-updates-later.md`, a cut that keeps a frame
//! past `MAX_FRAME`).

use super::*;

/// The journal of `three("whole")`, written again with its id and its three transactions after a
/// header base of `base` with the checksum `[9; 32]`, the last frame damaged. The running record
/// marks the zone at the base and at the first frame, so the files, which hold no update, are the
/// zone at the base, and the frames past it replay onto them. Gives the directory, the id of the
/// journal, and the checksums of its frames as they were written.
fn rebased(base: u64) -> (tempfile::TempDir, [u8; 16], Vec<[u8; 32]>) {
    let (dir, first) = three("whole");
    let reading = zone::journal::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
    let header = Header {
        base,
        base_checksum: [9; 32],
        ..reading.header.clone()
    };
    let mut bytes = Vec::new();
    header.write(&mut bytes);
    let mut sums = Vec::new();
    for (step, (transaction, _)) in (1..).zip(&reading.transactions) {
        let mut moved = transaction.clone();
        moved.sequence = base + step;
        sums.push(moved.write(&mut bytes).unwrap());
    }
    *bytes.last_mut().unwrap() ^= 1;
    std::fs::write(journal(&dir), &bytes).unwrap();
    set_marks(&stopped(&dir), first, (base, [9; 32]), (base + 1, sums[0]));
    (dir, first, sums)
}

/// The ledger records no sequence past `i64::MAX`, so the cut refuses a point past it before it
/// says or makes anything (plan pass CBP-002). The journal holds whole frames at `i64::MAX` and one
/// past it, and its last good frame is the one past it. The refusal names `--at`. The control: a
/// cut at `i64::MAX` is decided and made, keeps one frame, and starts.
#[test]
fn a_cut_past_the_highest_sequence_of_the_ledger_is_refused() {
    let base = u64::try_from(i64::MAX).unwrap() - 1;
    let (dir, first, _) = rebased(base);
    let error = stopped(&dir)
        .decide_cut(&example_test(), None)
        .expect_err("past the ledger");
    assert!(matches!(error, JournalCommandError::Refused(_)), "{error}");
    let words = format!(
        "the point {} of zone example-test is past {}, the highest sequence that the ledger \
         records. A point at or below it, given with `--at`, keeps the frames up to it",
        base + 2,
        i64::MAX
    );
    assert!(error.to_string().contains(&words), "{error}");
    assert_eq!(cut_rows(&dir), 0);
    let CutDecision::Cut(cut) = cut_at(&dir, Some(base + 1), "cut-1", 5) else {
        panic!("a cut is decided");
    };
    assert_eq!((cut.at(), cut.base(), cut.from()), (base + 1, base, first));
    let reading = zone::journal::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
    let replacement = zone::journal::Replacement::Cut {
        at: base + 1,
        from: zone::journal::JournalId::new(first),
    };
    assert_eq!(reading.header.replacement, Some(replacement));
    let kept: Vec<u64> = reading
        .transactions
        .iter()
        .map(|(t, _)| t.sequence)
        .collect();
    assert_eq!(kept, [base + 1]);
    assert_eq!(cut_rows(&dir), 1);
    let (_manager, _live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert_eq!(replayed.replayed, [(example_test(), 1)]);
}
