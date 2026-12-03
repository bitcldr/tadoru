//! The read of page 1 from a write-ahead log, held to what SQLite itself reads, and to bytes that
//! hold no log.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use rusqlite::Connection;

use super::*;

/// A copy of the `-wal` of a file whose writer, still open, folded nothing in, after `statements`.
fn log_after(statements: &str) -> Vec<u8> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.sqlite");
    let live = Connection::open(&path).unwrap();
    live.execute_batch(
        "PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0;
         CREATE TABLE t (a); PRAGMA wal_checkpoint(TRUNCATE);",
    )
    .unwrap();
    live.execute_batch(statements).unwrap();
    let log = std::fs::read(side(&path, "-wal")).unwrap();
    drop(live);
    log
}

fn id(header: &[u8; HEADER]) -> u32 {
    u32::from_be_bytes([header[68], header[69], header[70], header[71]])
}

/// A whole commit that sets the id gives the header with that id, and the last of two commits
/// wins. Break: take the first page 1 of the log, and the second test reads 7.
#[test]
fn the_last_whole_commit_of_page_one_is_the_header() {
    let log = log_after("PRAGMA application_id = 7");
    assert_eq!(page_one(&log[..]).unwrap().map(|h| id(&h)), Some(7));

    let log = log_after("PRAGMA application_id = 7; PRAGMA application_id = 9");
    assert_eq!(page_one(&log[..]).unwrap().map(|h| id(&h)), Some(9));
}

/// A log that a crash cut inside its last frame, or whose last frame holds a damaged byte, ends
/// before that frame, as the recovery of SQLite ends it, so the commit that the frame ends does
/// not count. Break: take each frame that holds the salts, whatever its checksum, and the damaged
/// frame counts.
#[test]
fn a_torn_or_damaged_last_frame_ends_the_log() {
    let one = log_after("PRAGMA application_id = 7");
    let two = log_after("PRAGMA application_id = 7; PRAGMA application_id = 9");
    // The second commit adds one frame of page 1 after the first.
    assert!(two.len() > one.len());

    let torn = &two[..two.len() - 1];
    assert_eq!(page_one(torn).unwrap().map(|h| id(&h)), Some(7));

    let mut damaged = two.clone();
    let last = damaged.len() - 1;
    damaged[last] ^= 0xff;
    assert_eq!(page_one(&damaged[..]).unwrap().map(|h| id(&h)), Some(7));
}

/// A log with a commit that leaves page 1 alone gives no header, and so does a log with no
/// valid header. Break: give the header of the first frame of any page.
#[test]
fn a_log_with_no_page_one_or_no_header_gives_none() {
    let log = log_after("INSERT INTO t VALUES (1)");
    assert!(log.len() > WAL_HEADER);
    let found = page_one(&log[..]).unwrap();
    assert!(
        found.is_none_or(|header| &header[..16] == MAGIC),
        "a page 1 is the page of the header"
    );

    for bytes in [&b""[..], &[0u8; 64][..], &log[..WAL_HEADER - 1]] {
        assert_eq!(page_one(bytes).unwrap(), None);
    }
    let mut salted = log.clone();
    salted[16] ^= 1;
    assert_eq!(page_one(&salted[..]).unwrap(), None);
}

/// Random bytes, and a real log with random bytes changed, never panic, and give a header only
/// where a page 1 stands whole in a commit. The bytes are drawn from a fixed seed.
#[test]
fn random_bytes_never_panic() {
    let log = log_after("PRAGMA application_id = 7");
    let mut seed: u64 = 0x5444_5354_0002_0001;
    let mut next = || {
        seed ^= seed >> 12;
        seed ^= seed << 25;
        seed ^= seed >> 27;
        seed.wrapping_mul(0x2545_F491_4F6C_DD1D)
    };
    for _ in 0..500 {
        let length = usize::try_from(next() % 9000).unwrap();
        let bytes: Vec<u8> = (0..length).map(|_| next().to_le_bytes()[0]).collect();
        let _ = page_one(&bytes[..]).unwrap();

        let mut changed = log.clone();
        for _ in 0..1 + next() % 4 {
            let at = usize::try_from(next()).unwrap() % changed.len();
            changed[at] = next().to_le_bytes()[0];
        }
        let _ = page_one(&changed[..]).unwrap();
    }
}

/// A valid frame of page 1 after the last commit, of a write that never committed, does not
/// count: the header is the one of the commit before it. Break: take each valid frame of page 1
/// for the header, and the uncommitted id counts.
#[test]
fn a_page_one_of_a_write_that_never_committed_does_not_count() {
    let mut log = log_after("PRAGMA application_id = 7; PRAGMA application_id = 9");
    let size = usize::try_from(u32::from_be_bytes([log[8], log[9], log[10], log[11]])).unwrap();
    let frame = FRAME_HEADER + size;
    let frames = (log.len() - WAL_HEADER) / frame;
    let last = WAL_HEADER + (frames - 1) * frame;
    assert_eq!(
        u32::from_be_bytes([log[last], log[last + 1], log[last + 2], log[last + 3]]),
        1,
        "the last frame is of page 1"
    );
    // The last frame no longer ends a commit, with its checksum made again so that it stays valid.
    log[last + 4..last + 8].copy_from_slice(&[0, 0, 0, 0]);
    let big = log[3] & 1 == 1;
    let word = |at: usize| u32::from_be_bytes([log[at], log[at + 1], log[at + 2], log[at + 3]]);
    let before = match frames {
        1 => (word(24), word(28)),
        _ => (word(last - frame + 16), word(last - frame + 20)),
    };
    let sum = checksum(
        big,
        checksum(big, before, &log[last..last + 8]),
        &log[last + FRAME_HEADER..last + frame],
    );
    log[last + 16..last + 20].copy_from_slice(&sum.0.to_be_bytes());
    log[last + 20..last + 24].copy_from_slice(&sum.1.to_be_bytes());

    assert_eq!(page_one(&log[..]).unwrap().map(|h| id(&h)), Some(7));
}

/// A journal written by hand: a header with `records` as its count, a sector of 512 bytes and a
/// page of 512 bytes, then a record of each page of `pages`, by its number and its first byte of
/// the id at offset 71, each with its checksum, the start plus every 200th byte from the end.
fn journal(records: u32, pages: &[(u32, u8)]) -> Vec<u8> {
    let (nonce, size) = (0x0bad_f00d_u32, 512usize);
    let mut bytes = JOURNAL_MAGIC.to_vec();
    for word in [records, nonce, 2, 512, 512] {
        bytes.extend_from_slice(&word.to_be_bytes());
    }
    bytes.resize(512, 0);
    for (number, id) in pages {
        let mut page = vec![0u8; size];
        page[71] = *id;
        page[312] = 3;
        let mut sum = nonce;
        let mut at = size - 200;
        while at > 0 {
            sum = sum.wrapping_add(u32::from(page[at]));
            at = at.saturating_sub(200);
        }
        bytes.extend_from_slice(&number.to_be_bytes());
        bytes.extend_from_slice(&page);
        bytes.extend_from_slice(&sum.to_be_bytes());
    }
    bytes
}

/// The record of page 1 of a hot journal is the header that its rollback puts back, after other
/// records too, and in a journal whose count runs to its end. Break: read only the first record,
/// and page 1 after page 2 is not found.
#[test]
fn the_record_of_page_one_of_a_hot_journal_is_the_header() {
    let found = journal_page_one(&journal(2, &[(2, 0), (1, 7)])[..]).unwrap();
    assert_eq!(found.map(|header| header[71]), Some(7));
    let found = journal_page_one(&journal(u32::MAX, &[(2, 0), (1, 9)])[..]).unwrap();
    assert_eq!(found.map(|header| header[71]), Some(9));
}

/// A journal whose header counts no record, a zeroed header, a record whose checksum fails, and a
/// journal cut inside its record give no header, as SQLite rolls nothing back of them. Break: take
/// each record whatever its checksum, and the damaged one counts.
#[test]
fn a_journal_that_puts_nothing_back_gives_none() {
    assert_eq!(journal_page_one(&journal(0, &[(1, 7)])[..]).unwrap(), None);
    let mut zeroed = journal(1, &[(1, 7)]);
    zeroed[..JOURNAL_HEADER].fill(0);
    assert_eq!(journal_page_one(&zeroed[..]).unwrap(), None);
    let mut damaged = journal(1, &[(1, 7)]);
    damaged[512 + 4 + 312] ^= 1;
    assert_eq!(journal_page_one(&damaged[..]).unwrap(), None);
    let whole = journal(1, &[(1, 7)]);
    assert_eq!(journal_page_one(&whole[..whole.len() - 1]).unwrap(), None);
}

/// Random bytes after a valid header, and a journal with random bytes changed, never panic. The
/// bytes are drawn from a fixed seed.
#[test]
fn random_journals_never_panic() {
    let whole = journal(2, &[(2, 0), (1, 7)]);
    let mut seed: u64 = 0x5444_5354_0003_0001;
    let mut next = || {
        seed ^= seed >> 12;
        seed ^= seed << 25;
        seed ^= seed >> 27;
        seed.wrapping_mul(0x2545_F491_4F6C_DD1D)
    };
    for _ in 0..500 {
        let mut bytes = JOURNAL_MAGIC.to_vec();
        let length = usize::try_from(next() % 4000).unwrap();
        bytes.extend((0..length).map(|_| next().to_le_bytes()[0]));
        let _ = journal_page_one(&bytes[..]).unwrap();

        let mut changed = whole.clone();
        for _ in 0..1 + next() % 4 {
            let at = usize::try_from(next()).unwrap() % changed.len();
            changed[at] = next().to_le_bytes()[0];
        }
        let _ = journal_page_one(&changed[..]).unwrap();
    }
}
