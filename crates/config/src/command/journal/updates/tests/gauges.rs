//! The gauges of the journals, and the count of the records of a zone.

use super::*;

/// The count of the gauge `dns_journal_transactions` follows the transactions past the base of
/// each zone, as the next start replays them: 0 with no journal, one for each update, 0 after a
/// checkpoint, which moves the base. A sample with nothing moved reads no journal, and a new
/// revision with the same file works out the base again and reads none either. A freeze
/// checkpoints the zone where an update sits past the base, so its own transaction is the one
/// past the new base, and a thaw is a base of its own. The values are written out, so a count
/// that goes wrong for every writer alike fails. A read settles at once here, so a sample a few
/// milliseconds after a write can keep it.
#[test]
fn the_gauge_counts_the_transactions_past_the_base() {
    use crate::command::JournalCount::Count;
    let (_dir, manager, _live) = serving();
    manager.set_gauge_settle_for_tests(std::time::Duration::ZERO);
    let id = example_test();
    let count = || manager.zones().journal_transactions().get(&id).copied();
    let reads = || crate::command::zone_files::checkpoint::GAUGE_READS.with(std::cell::Cell::get);
    assert_eq!(count(), Some(Count(0)), "no journal yet");
    for n in 0..3 {
        update_n(&manager, n, 200 + i64::try_from(n).unwrap());
    }
    assert_eq!(count(), Some(Count(3)));
    let before = reads();
    assert_eq!(count(), Some(Count(3)), "a sample with nothing moved");
    assert_eq!(reads(), before, "an idle sample reads no journal");
    manager
        .zones()
        .checkpoint(
            &id,
            (
                crate::command::tests::by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(300),
        )
        .unwrap();
    assert_eq!(count(), Some(Count(0)), "a checkpoint moves the base");
    assert_eq!(
        reads(),
        before,
        "a new revision reads no journal that did not move"
    );
    update_n(&manager, 9, 310);
    assert_eq!(count(), Some(Count(1)));
    manager
        .zones()
        .freeze(
            &id,
            crate::command::tests::id("freeze-count"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(320),
        )
        .unwrap();
    assert_eq!(count(), Some(Count(1)), "the freeze after its checkpoint");
    manager
        .zones()
        .thaw(
            &id,
            crate::command::tests::id("thaw-count"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(330),
            crate::ThawSerial::AsWritten,
        )
        .unwrap();
    assert_eq!(count(), Some(Count(0)), "a thaw is a base");
}

/// What the gauge cannot count is unknown, and not 0: a journal that does not read, one damaged
/// before its end, one of another zone, and a journal missing where the ledger knows of one. A
/// short last frame, a torn append, counts the whole transactions before it. A link at the
/// journal is unknown, as a start stops such a zone, and it takes no update: the writer follows no
/// link, so the update fails. A zone that a revision deletes has no count.
#[test]
fn the_gauge_says_what_it_cannot_count() {
    use crate::command::JournalCount::{Count, Unknown};
    let (dir, manager, _live) = serving();
    let id = example_test();
    let count = || manager.zones().journal_transactions().get(&id).copied();
    for n in 0..3 {
        update_n(&manager, n, 200 + i64::try_from(n).unwrap());
    }
    let path = journal(&dir);
    let whole = std::fs::read(&path).unwrap();
    assert_eq!(count(), Some(Count(3)));

    // Damage before the end, written in place at the same length. The journal changed a moment
    // ago, so the gauge reads it again whatever its times.
    let mut damaged = whole.clone();
    let middle = damaged.len() / 2;
    damaged[middle] ^= 0xff;
    assert!(matches!(
        zone::journal::read(&damaged).unwrap().end,
        zone::journal::End::Damaged { .. }
    ));
    std::fs::write(&path, &damaged).unwrap();
    assert_eq!(count(), Some(Unknown), "a journal damaged before its end");
    // A torn append: the last frame short by one octet.
    std::fs::write(&path, &whole[..whole.len() - 1]).unwrap();
    assert_eq!(count(), Some(Count(2)), "a torn append");
    // A whole journal whose header names another zone: a start stops the zone.
    let (mut header, at) = zone::journal::Header::read(&whole).unwrap();
    header.zone = zone::ZoneId::new("other-test").unwrap();
    let mut other = Vec::new();
    header.write(&mut other);
    other.extend_from_slice(&whole[at..]);
    assert_eq!(
        zone::journal::read(&other).unwrap().end,
        zone::journal::End::Whole
    );
    std::fs::write(&path, &other).unwrap();
    assert_eq!(count(), Some(Unknown), "a journal of another zone");
    std::fs::write(&path, b"not a journal").unwrap();
    assert_eq!(count(), Some(Unknown), "a journal that does not read");
    std::fs::remove_file(&path).unwrap();
    assert_eq!(
        count(),
        Some(Unknown),
        "a journal that the ledger knows, missing"
    );

    // A link: the writer follows none, so the update fails, and nothing is appended through it.
    let aside = dir.path().join("aside.jnl");
    std::fs::write(&aside, &whole).unwrap();
    std::os::unix::fs::symlink(&aside, &path).unwrap();
    assert_eq!(
        count(),
        Some(Unknown),
        "a link, which the gauge does not follow"
    );
    let failed = manager
        .zones()
        .submit_update(command("u7", add("h7", 1)), UnixSeconds::new(260))
        .expect_err("the writer follows no link");
    let failed = format!("{failed:?}");
    assert!(failed.contains("is a symbolic link"), "{failed}");
    assert_eq!(
        std::fs::read(&aside).unwrap(),
        whole,
        "nothing through the link"
    );
    assert_eq!(count(), Some(Unknown), "no update through the link");

    let file = |name: &str| zone_file("example-test", name);
    generation(
        &manager,
        "delete",
        Payload::Batch(vec![
            Payload::DeleteFile {
                path: file("zone.toml"),
            },
            Payload::DeleteFile {
                path: file("records.zone"),
            },
        ]),
        300,
    );
    assert_eq!(count(), None, "a zone that the revision deletes");
}

/// A journal whose inode changed less than `GAUGE_SETTLE` before a read is read again at the
/// next sample, whatever its key. Two writes in one tick of the clock of the file system leave
/// the same times, so a write over the journal at its length can keep its key. Once a read
/// settles, a sample with nothing moved reads nothing. A test of the first half found a count
/// kept over such a write, once in three runs.
#[test]
fn the_gauge_reads_a_journal_that_changed_a_moment_ago_again() {
    use crate::command::JournalCount::{Count, Unknown};
    let (dir, manager, _live) = serving();
    let id = example_test();
    let count = || manager.zones().journal_transactions().get(&id).copied();
    let reads = || crate::command::zone_files::checkpoint::GAUGE_READS.with(std::cell::Cell::get);
    update_n(&manager, 0, 200);
    let before = reads();
    assert_eq!(count(), Some(Count(1)));
    assert_eq!(count(), Some(Count(1)));
    assert_eq!(
        reads() - before,
        2,
        "a journal written a moment ago is read at each sample"
    );
    let path = journal(&dir);
    let whole = std::fs::read(&path).unwrap();
    let mut damaged = whole.clone();
    let last = damaged.len() - 1;
    damaged[last] ^= 0xff;
    std::fs::write(&path, &damaged).unwrap();
    assert_eq!(
        count(),
        Some(Unknown),
        "a write over the journal at its length"
    );
    manager.set_gauge_settle_for_tests(std::time::Duration::ZERO);
    let before = reads();
    assert_eq!(count(), Some(Unknown));
    assert_eq!(count(), Some(Unknown));
    assert_eq!(reads() - before, 1, "a read that settled is kept");
    // A write at the same length in a later tick: only the times of the file tell it apart.
    std::fs::write(&path, &whole).unwrap();
    std::fs::File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000))
        .unwrap();
    assert_eq!(count(), Some(Count(1)), "a write in a later tick");
}

/// An update carries the size of its zone to the next, so the records of the zone are counted
/// one by one once, for the first update.
#[test]
fn an_update_counts_the_records_of_its_zone_once() {
    let (_dir, manager, _live) = serving();
    crate::command::zone_files::checkpoint::RECORD_COUNTS.with(|counts| counts.set(0));
    for n in 0..3 {
        update_n(&manager, n, 200);
    }
    assert_eq!(
        crate::command::zone_files::checkpoint::RECORD_COUNTS.with(std::cell::Cell::get),
        1
    );
}
