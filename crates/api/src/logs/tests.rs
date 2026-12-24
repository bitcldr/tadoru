//! The ring, its writer, the protocol of a line, the close and the repair after a panic.
//! Each test names the break that it catches.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;

/// A line of exactly the octets of `text`, with no spare capacity, as the pipe makes one.
fn line(text: &[u8], target: &str) -> NewLine {
    let mut octets = Vec::with_capacity(text.len());
    octets.extend_from_slice(text);
    NewLine {
        at_ms: UnixMillis::new(1),
        level: Level::Info,
        target: target.into(),
        place: None,
        line: Arc::new(octets),
    }
}

/// A line of `len` octets `x` in a buffer of `capacity`, as a pipe can hand one over.
fn spare(len: usize, capacity: usize, target: &str) -> NewLine {
    let mut octets = Vec::with_capacity(capacity);
    octets.resize(len, b'x');
    assert_eq!(octets.capacity(), capacity);
    NewLine {
        at_ms: UnixMillis::new(1),
        level: Level::Info,
        target: target.into(),
        place: None,
        line: Arc::new(octets),
    }
}

/// The octets of the allocation that an entry holds: the capacity of a shared line, the length of
/// a copy.
fn size(entry: &Entry) -> usize {
    match &entry.line {
        Octets::Shared(line) => line.capacity(),
        Octets::Owned(owned) => owned.octets.len(),
    }
}

/// A line of `len` octets `x`, with no target.
fn plain(len: usize) -> NewLine {
    line(&vec![b'x'; len], "")
}

fn server() -> (Writer, Reader) {
    Ring::open(Epoch::new(7))
}

/// The seq and the cost of each entry of the ring, and the octets that it counts.
fn held(lines: &Lines) -> (Vec<(u64, usize)>, usize) {
    let entries = lines
        .entries
        .iter()
        .map(|entry| (entry.seq.value(), entry.cost))
        .collect();
    (entries, lines.bytes)
}

fn look(reader: &Reader) -> (Vec<(u64, usize)>, usize) {
    held(&reader.ring.lines.lock().unwrap())
}

fn seqs(reader: &Reader) -> Vec<u64> {
    look(reader).0.into_iter().map(|(seq, _)| seq).collect()
}

/// Whether `seqs` run from their first one up by one.
fn contiguous(seqs: &[u64]) -> bool {
    seqs.windows(2).all(|pair| pair[1] == pair[0] + 1)
}

/// The ring keeps the newest 10,000 lines and drops the oldest. Break: evict at `len > LINES`, and
/// 10,001 are held.
#[test]
fn the_ring_keeps_ten_thousand_lines_and_drops_the_oldest() {
    let (mut writer, reader) = server();
    for _ in 0..10_000 {
        writer.push(line(b"x\n", "t"));
    }
    let held = seqs(&reader);
    assert_eq!((held.len(), held[0], held[9_999]), (10_000, 1, 10_000));
    assert_eq!(
        writer.push(line(b"x\n", "t")),
        Pushed::Ring(Seq::new(10_001))
    );
    let held = seqs(&reader);
    assert_eq!((held.len(), held[0], held[9_999]), (10_000, 2, 10_001));
    assert!(contiguous(&held));
    // Each line costs its 2 octets and its target of 1.
    assert_eq!(look(&reader).1, 30_000);
}

/// A ring of long lines keeps 256 KiB free for its backlog: lines of 65,536 octets, 60 of them in
/// 3,932,160. Break: no headroom, and 64 are held.
#[test]
fn a_ring_of_long_lines_keeps_its_headroom() {
    let (mut writer, reader) = server();
    for _ in 0..70 {
        writer.push(plain(65_536));
    }
    let (entries, bytes) = look(&reader);
    assert_eq!((entries.len(), entries[0].0, bytes), (60, 11, 3_932_160));
    assert_eq!(writer.held, 3_932_160);

    // Lines of 1,000 octets in buffers of 65,536 count their buffers, so 60 are held too.
    let (mut writer, reader) = server();
    for _ in 0..70 {
        writer.push(spare(1_000, 65_536, ""));
    }
    let (entries, bytes) = look(&reader);
    assert_eq!((entries.len(), bytes), (60, 3_932_160));
}

/// A line past 64 KiB is held as its first 65,519 octets and the mark, in an allocation of 65,536,
/// and the ring keeps no handle of the long line. A character of two octets is never cut in two.
/// A line of exactly 64 KiB is shared. Breaks: share regardless of the size; cut at an octet.
#[test]
fn a_long_line_is_cut_with_its_mark() {
    let (mut writer, reader) = server();
    let long = line(&vec![b'x'; 71_680], "t");
    let original = Arc::clone(&long.line);
    assert_eq!(writer.push(long), Pushed::Ring(Seq::new(1)));
    assert_eq!(
        Arc::strong_count(&original),
        1,
        "the ring pins the long line"
    );
    let lines = reader.ring.lines.lock().unwrap();
    let entry = &lines.entries[0];
    assert!(matches!(&entry.line, Octets::Owned(owned) if owned.octets.len() == 65_536));
    assert_eq!(entry.cost, 65_537);
    assert!(entry.line()[..65_519].iter().all(|&octet| octet == b'x'));
    assert_eq!(&entry.line()[65_519..], b" [cut at 64 KiB]\n");
    drop(lines);

    // `é` is two octets, so octet 65,519 is the second half of one, and the cut steps back.
    let accents = "é".repeat(40_000);
    writer.push(line(accents.as_bytes(), ""));
    let lines = reader.ring.lines.lock().unwrap();
    let text = std::str::from_utf8(lines.entries[1].line()).unwrap();
    assert_eq!(text.len(), 65_518 + 17);
    assert!(text.ends_with("é [cut at 64 KiB]\n"));
    drop(lines);

    let exact = line(&vec![b'y'; 65_536], "");
    let shared = Arc::clone(&exact.line);
    writer.push(exact);
    let lines = reader.ring.lines.lock().unwrap();
    assert!(matches!(&lines.entries[2].line, Octets::Shared(line) if Arc::ptr_eq(line, &shared)));
    assert_eq!(lines.entries[2].line().len(), 65_536);
}

/// A buffer larger than its octets is counted by the allocation that the ring keeps. 1,000 octets
/// in a buffer of 70,000 are copied, with no mark, so the ring keeps no handle of the large buffer
/// and counts 1,000. 100 octets in a buffer of 4,096 are shared, and count 4,096. Breaks: a buffer
/// past the cut shared because its octets fit, and the ring pins 70,000; a shared line counted by
/// its length, and it counts 100.
#[test]
fn a_spare_capacity_is_copied_or_counted() {
    let (mut writer, reader) = server();
    let large = spare(1_000, 70_000, "t");
    let original = Arc::clone(&large.line);
    writer.push(large);
    assert_eq!(Arc::strong_count(&original), 1, "the ring pins the buffer");
    let small = spare(100, 4_096, "t");
    let shared = Arc::clone(&small.line);
    writer.push(small);
    let lines = reader.ring.lines.lock().unwrap();
    let copy = &lines.entries[0];
    assert!(matches!(&copy.line, Octets::Owned(_)));
    assert_eq!(
        (copy.line().len(), size(copy), copy.cost),
        (1_000, 1_000, 1_001)
    );
    assert!(copy.line().iter().all(|&octet| octet == b'x'));
    let kept = &lines.entries[1];
    assert!(matches!(&kept.line, Octets::Shared(line) if Arc::ptr_eq(line, &shared)));
    assert_eq!(kept.cost, 4_097);
    assert_eq!(lines.bytes, 5_098);
}

/// While a reader holds the ring, 256 lines wait in the backlog with their seqs, and the next 44
/// are lost and counted. Once the reader lets go, the next push moves the backlog in before its
/// own line. Breaks: a backlog of 257; the backlog moved in after the new line.
#[test]
fn a_held_ring_keeps_256_lines_then_is_busy() {
    let (mut writer, reader) = server();
    let hold = reader.hold();
    let pushed: Vec<_> = (0..300).map(|_| writer.push(line(b"x\n", ""))).collect();
    for (i, pushed) in pushed.iter().enumerate() {
        let expected = match i {
            0..256 => Pushed::Backlog(Seq::new(u64::try_from(i).unwrap() + 1)),
            _ => Pushed::Busy,
        };
        assert_eq!(*pushed, expected, "line {i}");
    }
    assert_eq!((reader.lost(), reader.backlog()), (44, 256));
    drop(hold);
    assert_eq!(writer.push(line(b"x\n", "")), Pushed::Ring(Seq::new(257)));
    let held = seqs(&reader);
    assert_eq!(held, (1..=257).collect::<Vec<_>>());
    assert_eq!((writer.backlog(), reader.backlog()), (0, 0));
}

/// The backlog takes no octets past the 4 MiB of the ring and itself: with 60 lines of 65,536 in
/// the ring, 4 more wait, and the fifth is lost. With an empty ring, 64 wait. Break: a backlog that
/// checks its own octets alone, and 64 wait beside the full ring.
#[test]
fn a_held_ring_keeps_its_backlog_within_its_octets() {
    for (before, waits) in [(60, 4), (0, 64)] {
        let (mut writer, reader) = server();
        for _ in 0..before {
            writer.push(plain(65_536));
        }
        let hold = reader.hold();
        let pushed: Vec<_> = (0..waits + 1).map(|_| writer.push(plain(65_536))).collect();
        assert!(
            pushed[..waits]
                .iter()
                .all(|pushed| matches!(pushed, Pushed::Backlog(_))),
            "{before}: {pushed:?}"
        );
        assert_eq!(pushed[waits], Pushed::Busy, "{before}");
        assert_eq!(writer.held + writer.backlog_bytes, 4_194_304, "{before}");
        drop(hold);
    }
}

/// The room of the backlog is free only after the writer drained it. The first reader holds the
/// ring while 64 lines of 65,536 fill the 4 MiB, and lets go. A second reader takes the ring before
/// any push, so a line of 2 octets is lost, with 64 lines in the backlog of 256. Once the second
/// lets go, a push drains the backlog. Break: a backlog that checks the lines of the ring and not
/// its own octets, and the line of 2 octets waits.
#[test]
fn a_second_reader_before_the_drain_keeps_the_backlog_full() {
    let (mut writer, reader) = server();
    let first = reader.hold();
    for _ in 0..64 {
        assert!(matches!(writer.push(plain(65_536)), Pushed::Backlog(_)));
    }
    drop(first);
    let second = reader.hold();
    assert_eq!(writer.push(line(b"x\n", "")), Pushed::Busy);
    assert_eq!(writer.backlog(), 64);
    drop(second);
    assert_eq!(writer.push(line(b"x\n", "")), Pushed::Ring(Seq::new(65)));
    // The 64 lines of 65,536 do not all fit the ring beside its headroom, and the oldest 5 left.
    assert_eq!(seqs(&reader), (6..=65).collect::<Vec<_>>());
    assert_eq!(reader.lost(), 1);
}

/// The steps of the protocol of the lines pushed after the first `skip` steps.
fn steps_after(reader: &Reader, skip: usize) -> Vec<Seen> {
    reader.seen().into_iter().skip(skip).collect()
}

/// No copy exists before its octets are reserved. The ring holds 60 cut lines and the
/// backlog 4, which is the whole 4 MiB. A line of 7 MiB under the held ring is lost, and no copy is
/// made for it. Once the reader lets go, a line of 7 MiB drains the backlog and evicts first: at
/// the moment of its copy, the copies alive are the 60 of the ring and its own, 3,932,160 octets,
/// inside what the ring counts. Break: the copy made before the lock, and 65 copies are alive at
/// that moment, 4,259,840 octets.
#[test]
fn no_copy_is_made_before_its_room() {
    let (mut writer, reader) = server();
    reader.arm();
    for _ in 0..60 {
        writer.push(plain(70_000));
    }
    let hold = reader.hold();
    for _ in 0..4 {
        assert!(matches!(writer.push(plain(70_000)), Pushed::Backlog(_)));
    }
    assert_eq!(reader.live(), 64 * 65_536);
    let before = reader.seen().len();
    assert_eq!(writer.push(plain(7 << 20)), Pushed::Busy);
    assert!(
        steps_after(&reader, before).is_empty(),
        "a refused line was copied"
    );
    drop(hold);

    let before = reader.seen().len();
    assert!(matches!(writer.push(plain(7 << 20)), Pushed::Ring(_)));
    let steps = steps_after(&reader, before);
    let allocated: Vec<_> = steps
        .iter()
        .filter(|seen| seen.step == Step::Allocated)
        .collect();
    assert_eq!(allocated.len(), 1, "{steps:?}");
    assert_eq!(allocated[0].live, 3_932_160, "{steps:?}");
    assert_eq!(allocated[0].accounted, 3_932_160, "{steps:?}");
    // The 4 of the backlog each evicted one, and the line of 7 MiB one more.
    let evicted = steps
        .iter()
        .filter(|seen| seen.step == Step::Evicted)
        .count();
    assert_eq!(evicted, 5);
    for seen in reader.seen() {
        if seen.step == Step::Allocated {
            assert!(seen.live <= seen.accounted, "{seen:?}");
        }
        assert!(seen.live <= 4_194_304, "{seen:?}");
    }
}

/// A bound of the tests: 8 lines, 1024 octets with 256 of headroom, a backlog of 8, a cut at 256.
fn tight() -> (Writer, Reader) {
    Ring::with_bounds(
        Epoch::new(7),
        Bounds {
            lines: 8,
            bytes: 1024,
            headroom: 256,
            backlog: 8,
            cut: 256,
        },
    )
}

/// A copy takes exactly the octets that were reserved for it. Under a held ring of 1024 octets,
/// three copies of 256 wait, and a fourth is reserved: at its allocation the copies alive are 1024,
/// as the ring counts, and none is past the cut. A fifth is lost before any allocation. Break: a
/// copy made before the backlog admits it, and at the moment of the fifth copy 1,280 octets are
/// alive.
#[test]
fn a_copy_takes_exactly_its_reservation() {
    let (mut writer, reader) = tight();
    reader.arm();
    let hold = reader.hold();
    for seq in 1..=4 {
        assert_eq!(writer.push(plain(300)), Pushed::Backlog(Seq::new(seq)));
    }
    let before = reader.seen().len();
    assert_eq!(writer.push(plain(300)), Pushed::Busy);
    assert_eq!(reader.live(), 1024);
    let late = steps_after(&reader, before);
    assert!(late.is_empty(), "the lost line was copied: {late:?}");
    drop(hold);
    let steps = reader.seen();
    let allocated: Vec<_> = steps
        .iter()
        .filter(|seen| seen.step == Step::Allocated)
        .collect();
    assert_eq!(allocated.len(), 4, "{steps:?}");
    for seen in &allocated {
        assert!(
            seen.live <= seen.accounted && seen.accounted <= 1024,
            "{seen:?}"
        );
    }
    assert_eq!((allocated[3].live, allocated[3].accounted), (1024, 1024));
    assert!(writer.backlog.iter().all(|entry| size(entry) <= 256));
}

/// A line that costs more than the ring can hold after an eviction is lost, and the ring keeps
/// what it holds. Break: no check under the lock, and the eviction empties the ring for a line
/// that does not fit.
#[test]
fn a_line_larger_than_an_empty_ring_is_refused() {
    let (mut writer, reader) = tight();
    writer.push(plain(10));
    writer.push(plain(10));
    let target = "t".repeat(1000);
    assert_eq!(writer.push(line(b"x\n", &target)), Pushed::Busy);
    assert_eq!(seqs(&reader), [1, 2]);
    assert_eq!(reader.lost(), 1);
}

/// A reader that panics while it holds the ring poisons the lock. The writer takes it back,
/// clears the poison and goes on. Break: a poisoned lock taken as held, and the
/// line waits in the backlog.
#[test]
fn a_reader_that_panics_under_the_lock_leaves_the_ring_working() {
    let (mut writer, reader) = server();
    writer.push(line(b"a\n", ""));
    let panicking = reader.clone();
    let ended = std::thread::spawn(move || {
        let _hold = panicking.hold();
        panic!("a test reader panics under the lock");
    })
    .join();
    assert!(ended.is_err());
    assert!(reader.ring.lines.is_poisoned());
    assert_eq!(writer.push(line(b"b\n", "")), Pushed::Ring(Seq::new(2)));
    assert!(!reader.ring.lines.is_poisoned());
    assert_eq!(seqs(&reader), [1, 2]);
}

/// The writer stopped by a panic at each boundary of a mutation. After the thread ends,
/// the lock is no longer poisoned, the octets equal the costs of the entries, each seq is in the
/// ring once and in order, the ring says that it stopped, and each line sent is in the ring or
/// counted, but the one that the panic stopped, which the binary counts. Breaks: no repair in the
/// close, and the octets count an entry that left; no check of the seq in the drain, and a line of
/// the backlog is in the ring twice.
#[test]
fn a_writer_panic_at_each_boundary_leaves_a_whole_ring() {
    for point in [
        Point::Evicted,
        Point::Reserved,
        Point::Allocated,
        Point::Moved,
    ] {
        let (mut writer, reader) = tight();
        let inside = reader.clone();
        let ended = std::thread::spawn(move || {
            match point {
                // A full ring, so the next line evicts.
                Point::Evicted => {
                    for _ in 0..8 {
                        writer.push(plain(10));
                    }
                }
                // Two lines that wait while a reader holds the ring.
                Point::Moved => {
                    let hold = inside.hold();
                    for _ in 0..2 {
                        writer.push(plain(10));
                    }
                    drop(hold);
                }
                Point::Reserved | Point::Allocated => {
                    writer.push(plain(10));
                }
            }
            writer.fail_at = Some(point);
            writer.push(plain(300))
        })
        .join();
        assert!(ended.is_err(), "{point:?}: the push ended");
        let expected_sent = match point {
            Point::Evicted => 9,
            Point::Moved => 3,
            Point::Reserved | Point::Allocated => 2,
        };
        assert!(!reader.ring.lines.is_poisoned(), "{point:?}");
        let (entries, bytes) = look(&reader);
        let held: Vec<_> = entries.iter().map(|&(seq, _)| seq).collect();
        assert!(contiguous(&held), "{point:?}: {held:?}");
        assert_eq!(
            bytes,
            entries.iter().map(|&(_, cost)| cost).sum::<usize>(),
            "{point:?}"
        );
        assert!(reader.stopped(), "{point:?}");
        let newest = held.last().copied().unwrap_or(0);
        assert_eq!(newest + reader.lost() + 1, expected_sent, "{point:?}");
    }
}

/// The close accounts for the backlog. With the ring held, its 10 lines are discarded
/// and counted. With the ring free, they move in. With no panic the ring does not say that it
/// stopped, and a writer that ends in a panic says so. Breaks: a backlog dropped with no count;
/// `stopped` set at every close.
#[test]
fn a_closed_writer_accounts_its_backlog() {
    let (mut writer, reader) = server();
    let hold = reader.hold();
    for _ in 0..10 {
        writer.push(line(b"x\n", ""));
    }
    assert_eq!((writer.backlog(), reader.backlog()), (10, 10));
    assert_eq!(writer.close(), Closed { discarded: 10 });
    drop(hold);
    assert_eq!((reader.lost(), reader.backlog()), (10, 0));
    assert!(seqs(&reader).is_empty());
    assert!(!reader.stopped());

    let (mut writer, reader) = server();
    let hold = reader.hold();
    for _ in 0..10 {
        writer.push(line(b"x\n", ""));
    }
    drop(hold);
    assert_eq!(writer.close(), Closed { discarded: 0 });
    assert_eq!(seqs(&reader), (1..=10).collect::<Vec<_>>());
    assert_eq!(reader.lost(), 0);
    assert!(!reader.stopped());

    let (mut writer, reader) = server();
    let hold = reader.hold();
    let ended = std::thread::spawn(move || {
        for _ in 0..10 {
            writer.push(line(b"x\n", ""));
        }
        panic!("a test writer panics with a backlog");
    })
    .join();
    assert!(ended.is_err());
    drop(hold);
    assert_eq!(reader.lost(), 10);
    assert!(reader.stopped());
}

/// A line that a panic left in the ring and in the backlog is not lost at the close, also where a
/// reader holds the ring then. Two lines wait, the next push moves the first into the ring and
/// stops there, a reader takes the ring, and the close finds the lock held: it discards the second
/// alone. Break: no mark of the last line put into the ring, and the close counts both as lost.
#[test]
fn a_close_after_a_cut_move_counts_no_line_twice() {
    let (mut writer, reader) = tight();
    let hold = reader.hold();
    writer.push(plain(10));
    writer.push(plain(10));
    drop(hold);
    writer.fail_at = Some(Point::Moved);
    let stopped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| writer.push(plain(10))));
    assert!(stopped.is_err());
    let hold = reader.hold();
    assert_eq!(writer.close(), Closed { discarded: 1 });
    let newest = hold
        ._lines
        .entries
        .back()
        .map_or(0, |entry| entry.seq.value());
    drop(hold);
    assert_eq!(newest, 1);
    // Three lines were sent: the first is in the ring, the second is lost, and the third is the one
    // that the panic stopped, which the binary counts.
    assert_eq!(newest + reader.lost() + 1, 3);
}

/// A push after a move that a panic cut in half puts no line in the ring twice: the first line of
/// the backlog is in the ring and still in the backlog, and the next drain passes over it. Break:
/// no check of the seq in the drain, and seq 1 is in the ring twice.
#[test]
fn a_push_after_a_cut_move_puts_no_line_twice() {
    let (mut writer, reader) = tight();
    let hold = reader.hold();
    writer.push(plain(10));
    writer.push(plain(10));
    drop(hold);
    writer.fail_at = Some(Point::Moved);
    let stopped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| writer.push(plain(10))));
    assert!(stopped.is_err());
    writer.fail_at = None;
    assert_eq!(writer.push(plain(10)), Pushed::Ring(Seq::new(3)));
    assert_eq!(seqs(&reader), [1, 2, 3]);
    let (entries, bytes) = look(&reader);
    assert_eq!(bytes, entries.iter().map(|&(_, cost)| cost).sum::<usize>());
}

/// A drain that a panic stops part way keeps the octets of the ring counted for the backlog, also
/// after a caller caught the panic. Four copies of 256 wait, the ring frees, a retry moves three,
/// and moving the fourth evicts the first and stops. A reader then takes the poisoned ring, and two
/// more copies of 256 are lost before any allocation, so the copies alive never pass the 1024
/// octets of the ring. Break: the count of the ring set at the end of the drain alone, so it stays
/// at 0, both copies are made, and 1,280 octets are alive.
#[test]
fn a_cut_drain_keeps_the_ring_counted() {
    let (mut writer, reader) = tight();
    reader.arm();
    let hold = reader.hold();
    for seq in 1..=4 {
        assert_eq!(writer.push(plain(300)), Pushed::Backlog(Seq::new(seq)));
    }
    drop(hold);
    writer.fail_at = Some(Point::Evicted);
    let stopped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| writer.retry()));
    assert!(stopped.is_err());
    writer.fail_at = None;
    let hold = reader.hold();
    let before = reader.seen().len();
    assert_eq!(writer.push(plain(300)), Pushed::Busy);
    assert_eq!(writer.push(plain(300)), Pushed::Busy);
    let late = steps_after(&reader, before);
    assert!(late.is_empty(), "a copy was made: {late:?}");
    for seen in reader.seen() {
        assert!(seen.live <= 1024, "{seen:?}");
    }
    assert_eq!(reader.live(), 768);
    drop(hold);
}

/// The writer never waits on the probe of a test. While a test holds the record of the steps, a
/// writer on another thread pushes 50 lines and ends, and the steps that came then are not
/// recorded. Break: the record taken with `lock`, and the writer waits for the test.
#[test]
fn the_writer_goes_on_while_a_test_reads_the_probe() {
    let (mut writer, reader) = tight();
    reader.arm();
    let record = reader.ring.hooks.seen.lock().unwrap();
    let (done, ended) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for _ in 0..50 {
            writer.push(plain(300));
        }
        let _ = done.send(());
    });
    let pushed = ended.recv_timeout(std::time::Duration::from_secs(10));
    drop(record);
    assert!(pushed.is_ok(), "the writer waited on the probe");
    assert!(reader.seen().is_empty());
}

/// A small generator of the property test, seeded so a failure repeats: xorshift64*, as the
/// property tests of the cursors use.
struct Seeded(u64);

impl Seeded {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, bound: u64) -> usize {
        usize::try_from(self.next() % bound).unwrap()
    }

    /// A text of about `len` octets of characters of one to four octets.
    fn text(&mut self, len: usize) -> String {
        let mut text = String::new();
        while text.len() < len {
            text.push(['a', 'é', '€', '😀'][self.below(4)]);
        }
        text
    }
}

/// A line in the model: its seq, its cost and its octets.
type Kept = (u64, usize, Vec<u8>);

/// A model of the ring, written apart from the code: every line that entered the ring,
/// and the ring as the longest run of the newest of them within 8 lines and 768 octets.
#[derive(Default)]
struct Model {
    entered: Vec<Kept>,
    backlog: VecDeque<Kept>,
    next: u64,
    lost: u64,
}

impl Model {
    fn ring(&self) -> &[Kept] {
        let mut start = self.entered.len();
        let mut bytes = 0;
        while start > 0 {
            let cost = self.entered[start - 1].1;
            if self.entered.len() - start == 8 || bytes + cost > 768 {
                break;
            }
            bytes += cost;
            start -= 1;
        }
        &self.entered[start..]
    }

    fn bytes(&self) -> usize {
        self.ring().iter().map(|kept| kept.1).sum()
    }

    fn drain(&mut self) {
        self.entered.extend(self.backlog.drain(..));
    }

    /// The octets that the ring keeps of `text` in a buffer of `capacity`, and the octets that it
    /// counts for them: all of them in the shared buffer, all of them in a copy, or the longest
    /// start of 239 octets or less that ends on a character, and the mark.
    fn kept(text: &str, capacity: usize) -> (Vec<u8>, usize) {
        if capacity <= 256 {
            return (text.as_bytes().to_vec(), capacity);
        }
        if text.len() <= 256 {
            return (text.as_bytes().to_vec(), text.len());
        }
        let end = (0..=239)
            .rev()
            .find(|&end| text.is_char_boundary(end))
            .unwrap();
        let mut kept = text.as_bytes()[..end].to_vec();
        kept.extend_from_slice(b" [cut at 64 KiB]\n");
        let size = kept.len();
        (kept, size)
    }

    fn push(&mut self, text: &str, capacity: usize, target: usize, held: bool) -> Pushed {
        if !held {
            self.drain();
        }
        let (octets, size) = Self::kept(text, capacity);
        let cost = size + target;
        let backlog: usize = self.backlog.iter().map(|kept| kept.1).sum();
        let fits = match held {
            false => cost <= 768,
            true => cost <= 768 && self.backlog.len() < 8 && self.bytes() + backlog + cost <= 1024,
        };
        if !fits {
            self.lost += 1;
            return Pushed::Busy;
        }
        self.next += 1;
        let kept = (self.next, cost, octets);
        match held {
            false => {
                self.entered.push(kept);
                Pushed::Ring(Seq::new(self.next))
            }
            true => {
                self.backlog.push_back(kept);
                Pushed::Backlog(Seq::new(self.next))
            }
        }
    }
}

/// The ring and the model agree, and the bounds hold.
fn agree(lines: &Lines, writer: &Writer, model: &Model, seed: u64, step: usize) {
    let ring: Vec<Kept> = lines
        .entries
        .iter()
        .map(|entry| (entry.seq.value(), entry.cost, entry.line().to_vec()))
        .collect();
    assert_eq!(ring, model.ring(), "seed {seed} step {step}: the ring");
    for entry in lines.entries.iter().chain(&writer.backlog) {
        assert!(size(entry) <= 256, "seed {seed} step {step}: past the cut");
    }
    let backlog: Vec<Kept> = writer
        .backlog
        .iter()
        .map(|entry| (entry.seq.value(), entry.cost, entry.line().to_vec()))
        .collect();
    assert_eq!(
        backlog,
        model.backlog.iter().cloned().collect::<Vec<_>>(),
        "seed {seed} step {step}: the backlog"
    );
    let bytes: usize = ring.iter().map(|kept| kept.1).sum();
    assert_eq!(lines.bytes, bytes, "seed {seed} step {step}");
    assert!(bytes <= 768, "seed {seed} step {step}");
    assert!(
        bytes + writer.backlog_bytes <= 1024,
        "seed {seed} step {step}"
    );
    assert_eq!(writer.ring.lost.load(Ordering::Relaxed), model.lost);
}

/// The ring follows its model through random pushes of lines of many sizes and characters, holds
/// and lets go of a reader, retries and a close. Breaks: an eviction to the whole 1024 octets and
/// not to 768; a backlog that ignores the octets of the ring; any break of the tests above.
#[test]
fn the_ring_follows_its_model() {
    for seed in 1..=1024_u64 {
        let mut random = Seeded(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let (mut writer, reader) = tight();
        let mut model = Model::default();
        let mut hold: Option<Hold<'_>> = None;
        for step in 0..300 {
            match random.below(10) {
                0 if hold.is_none() => hold = Some(reader.hold()),
                1 => hold = None,
                2 => {
                    writer.retry();
                    if hold.is_none() {
                        model.drain();
                    }
                }
                _ => {
                    let len = match random.below(8) {
                        0 => 257 + random.below(200),
                        _ => random.below(120),
                    };
                    let text = random.text(len);
                    let target = random.below(20);
                    // One line in four has a buffer larger than its octets.
                    let capacity = match random.below(4) {
                        0 => text.len() + 1 + random.below(300),
                        _ => text.len(),
                    };
                    let mut octets = Vec::with_capacity(capacity);
                    octets.extend_from_slice(text.as_bytes());
                    let pushed = writer.push(NewLine {
                        at_ms: UnixMillis::new(1),
                        level: Level::Info,
                        target: "t".repeat(target).into(),
                        place: None,
                        line: Arc::new(octets),
                    });
                    let expected = model.push(&text, capacity, target, hold.is_some());
                    assert_eq!(pushed, expected, "seed {seed} step {step}");
                }
            }
            match &hold {
                Some(hold) => agree(&hold._lines, &writer, &model, seed, step),
                None => agree(
                    &reader.ring.lines.lock().unwrap(),
                    &writer,
                    &model,
                    seed,
                    step,
                ),
            }
        }
        let waiting = u64::try_from(model.backlog.len()).unwrap();
        let closed = writer.close();
        match hold {
            Some(_) => {
                assert_eq!(closed.discarded, waiting, "seed {seed}");
                model.lost += waiting;
                model.backlog.clear();
            }
            None => {
                assert_eq!(closed.discarded, 0, "seed {seed}");
                model.drain();
            }
        }
        drop(hold);
        let lines = reader.ring.lines.lock().unwrap();
        let ring: Vec<_> = lines
            .entries
            .iter()
            .map(|entry| entry.seq.value())
            .collect();
        let expected: Vec<_> = model.ring().iter().map(|kept| kept.0).collect();
        assert_eq!(ring, expected, "seed {seed}: after the close");
        assert_eq!(reader.lost(), model.lost, "seed {seed}");
    }
}

/// The seqs of a replay.
fn replayed(replay: &Replay) -> Vec<u64> {
    replay.lines.iter().map(|entry| entry.seq.value()).collect()
}

fn wide() -> Room {
    Room {
        lines: usize::MAX,
        bytes: usize::MAX,
    }
}

/// A replay gives the lines from `from` and below `before`, oldest first, and counts the seqs of
/// that range that the ring no longer holds. Break: a range that takes `before`
/// itself.
#[test]
fn a_replay_gives_its_range_oldest_first() {
    let (mut writer, _reader) = tight();
    for _ in 0..20 {
        writer.push(plain(10));
    }
    assert_eq!(writer.next_seq(), Seq::new(21));
    let all = writer.replay(None, Seq::new(21), wide()).unwrap();
    let kept: Vec<u64> = replayed(&all);
    assert!(contiguous(&kept), "{kept:?}");
    assert_eq!(kept.last(), Some(&20));
    assert_eq!(all.unavailable, 20 - kept.len() as u64);
    assert_eq!(all.excluded, 0);
    let since = writer
        .replay(Some(Seq::new(18)), Seq::new(20), wide())
        .unwrap();
    assert_eq!(replayed(&since), [18, 19]);
    assert_eq!((since.unavailable, since.excluded), (0, 0));
    let none = writer
        .replay(Some(Seq::new(21)), Seq::new(21), wide())
        .unwrap();
    assert!(none.lines.is_empty());
    assert_eq!((none.unavailable, none.excluded), (0, 0));
}

/// A room smaller than the range keeps the newest lines with no hole, and counts the rest as
/// excluded, by its lines and by its octets. Break: a replay that skips a line too large for the
/// room and takes an older one.
#[test]
fn a_replay_keeps_the_newest_within_its_room() {
    let (mut writer, _reader) = server();
    for len in [10, 10, 10, 500, 10, 10] {
        writer.push(plain(len));
    }
    let by_lines = writer
        .replay(
            None,
            Seq::new(7),
            Room {
                lines: 2,
                bytes: usize::MAX,
            },
        )
        .unwrap();
    assert_eq!(replayed(&by_lines), [5, 6]);
    assert_eq!((by_lines.unavailable, by_lines.excluded), (0, 4));
    let by_bytes = writer
        .replay(
            None,
            Seq::new(7),
            Room {
                lines: usize::MAX,
                bytes: 100,
            },
        )
        .unwrap();
    assert_eq!(replayed(&by_bytes), [5, 6]);
    assert_eq!(by_bytes.excluded, 4);
    let cost: usize = by_bytes.lines.iter().map(|entry| entry.cost()).sum();
    assert!(cost <= 100, "{cost}");
}

/// A replay tries the lock alone: where a reader holds the ring it gives none, and once the reader
/// lets go it moves the backlog into the ring first, so the lines that waited are in it. Break: a
/// replay that reads the ring without the backlog.
#[test]
fn a_replay_waits_for_no_reader_and_takes_the_backlog() {
    let (mut writer, reader) = server();
    writer.push(plain(10));
    let hold = reader.hold();
    assert_eq!(writer.push(plain(10)), Pushed::Backlog(Seq::new(2)));
    assert!(writer.replay(None, Seq::new(3), wide()).is_none());
    drop(hold);
    let replay = writer.replay(None, Seq::new(3), wide()).unwrap();
    assert_eq!(replayed(&replay), [1, 2]);
    assert_eq!(writer.backlog(), 0);
    assert_eq!(seqs(&reader), [1, 2]);
}

/// The place of a line comes back with it. It costs no octets of the bound, because the text of the
/// file is a constant of the program and an entry holds only where it is. Breaks: the place left
/// out, an owned copy of the text in each entry.
#[test]
fn a_place_comes_back_and_costs_a_line_no_octets() {
    let place = Place {
        file: "crates/api/src/logs.rs",
        line: 7,
    };
    let (mut writer, reader) = server();
    writer.push(line(b"plain", "t"));
    writer.push(NewLine {
        place: Some(place),
        ..line(b"known", "t")
    });
    let lines = reader.ring.lines.lock().unwrap();
    let (plain, known) = (&lines.entries[0], &lines.entries[1]);
    assert_eq!((plain.place(), known.place()), (None, Some(place)));
    assert_eq!(plain.cost(), known.cost());
    assert!(size_of::<Option<Place>>() <= 3 * size_of::<usize>());
}
