//! The read of the ring: its filters, its cursors and their range, and its bounds. Each
//! test names the break that it catches.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::super::{Bounds, NewLine, Point, Pushed, Writer};
use super::*;

const EPOCH: Epoch = Epoch::new(7);

/// A ring of `lines` lines, with room enough for every line of these tests.
fn ring(lines: usize) -> (Writer, Reader) {
    Ring::with_bounds(
        EPOCH,
        Bounds {
            lines,
            bytes: 64 << 20,
            headroom: 256 << 10,
            backlog: 256,
            cut: 64 << 10,
        },
    )
}

/// A line of `len` octets, with no spare capacity and no target.
fn line(len: usize, level: Level, at_ms: u64) -> NewLine {
    let mut octets = Vec::with_capacity(len);
    octets.resize(len, b'x');
    NewLine {
        at_ms: crate::unsigned::unsigned_millis(at_ms),
        level,
        target: "".into(),
        place: None,
        line: Arc::new(octets),
    }
}

fn query(anchor: Anchor) -> Query {
    Query {
        level: Level::Trace,
        since_ms: None,
        until_ms: None,
        anchor,
        limit: Limit::new(Limit::MAX).unwrap(),
        source: None,
        text: None,
    }
}

fn after(seq: u64) -> Anchor {
    Anchor::After(Cursor::new(EPOCH, Seq::new(seq)))
}

fn before(seq: u64) -> Anchor {
    Anchor::Before(Cursor::new(EPOCH, Seq::new(seq)))
}

fn seqs(snapshot: &Snapshot) -> Vec<u64> {
    snapshot
        .lines()
        .iter()
        .map(|entry| entry.seq().value())
        .collect()
}

/// Cursors at the edges read with no overflow and no special case: seq 0 and
/// `u64::MAX`, a cursor past the newest, and an empty ring. Break: `c.seq + 1` before the check of
/// the range, and `After(u64::MAX)` panics in a debug build.
#[test]
fn cursors_at_the_edges_read_without_overflow() {
    let (_writer, reader) = ring(5);
    for anchor in [after(0), after(u64::MAX), before(0), before(u64::MAX)] {
        let read = reader.read(&query(anchor));
        assert_eq!(
            (seqs(&read), read.gap(), read.more(), read.newest()),
            (vec![], 0, false, None),
            "{anchor:?} on an empty ring"
        );
    }

    let (mut writer, reader) = ring(5);
    for _ in 0..9 {
        writer.push(line(2, Level::Info, 1));
    }
    let cases: [(Anchor, &[u64], u64); 12] = [
        (after(0), &[5, 6, 7, 8, 9], 4),
        (after(3), &[5, 6, 7, 8, 9], 1),
        (after(4), &[5, 6, 7, 8, 9], 0),
        (after(7), &[8, 9], 0),
        (after(9), &[], 0),
        (after(12), &[], 0),
        (after(u64::MAX), &[], 0),
        (before(0), &[], 0),
        (before(5), &[], 0),
        (before(7), &[6, 5], 0),
        (before(12), &[9, 8, 7, 6, 5], 0),
        (before(u64::MAX), &[9, 8, 7, 6, 5], 0),
    ];
    for (anchor, expected, gap) in cases {
        let read = reader.read(&query(anchor));
        assert_eq!(
            (seqs(&read).as_slice(), read.gap()),
            (expected, gap),
            "{anchor:?}"
        );
        assert_eq!(read.newest(), Some(Seq::new(9)));
        assert_eq!(read.oldest(), Some((Seq::new(5), 1)));
    }
}

/// A read copies lines while it holds fewer than 1 MiB of octets, so the line that crosses the
/// bound is the last: 17 lines of 65,000 (16 of them are 1,040,000 octets), and 16 of 65,536 (16 of
/// them are 1,048,576). Break: a read that stops before a line would cross the bound, and gives 16
/// and 15.
#[test]
fn a_read_stops_at_one_mib_and_one_line_more() {
    for (len, copied) in [(65_000, 17), (65_536, 16)] {
        let (mut writer, reader) = ring(100);
        for _ in 0..20 {
            writer.push(line(len, Level::Info, 1));
        }
        let read = reader.read(&query(Anchor::Newest));
        assert_eq!(read.lines().len(), copied, "{len}");
        assert!(read.more(), "{len}");
        assert_eq!(read.lines()[0].seq(), Seq::new(20));
    }
}

/// A cursor of another run reads as the newest lines, and says so. Break: the epoch ignored, and
/// the seq of the cursor is read as one of this run.
#[test]
fn a_cursor_of_another_epoch_reads_the_newest() {
    let (mut writer, reader) = ring(100);
    for _ in 0..10 {
        writer.push(line(2, Level::Info, 1));
    }
    let other = Epoch::new(8);
    for anchor in [
        Anchor::After(Cursor::new(other, Seq::new(4))),
        Anchor::Before(Cursor::new(other, Seq::new(4))),
    ] {
        let read = reader.read(&query(anchor));
        assert!(read.reset(), "{anchor:?}");
        assert_eq!(
            seqs(&read),
            (1..=10).rev().collect::<Vec<_>>(),
            "{anchor:?}"
        );
    }
    let read = reader.read(&query(after(4)));
    assert!(!read.reset());
    assert_eq!(seqs(&read), [5, 6, 7, 8, 9, 10]);
}

/// A poll whose cursor left the ring counts the lines that left: of 12,000 lines the ring holds
/// 2,001 to 12,000, so after seq 100 the gap is 1,900, and the poll starts at 2,001. Break: a gap
/// of `oldest - seq`, which is 1,901.
#[test]
fn a_cursor_that_left_the_ring_counts_its_gap() {
    let (mut writer, reader) = ring(10_000);
    for _ in 0..12_000 {
        writer.push(line(2, Level::Info, 1));
    }
    let read = reader.read(&Query {
        limit: Limit::new(5).unwrap(),
        ..query(after(100))
    });
    assert_eq!(read.gap(), 1_900);
    assert_eq!(seqs(&read), [2_001, 2_002, 2_003, 2_004, 2_005]);
    assert!(read.more());
}

/// A poll filtered by its level names the newest line that it looked at, so the next poll starts
/// past the lines that it did not take. Break: `newest` as the last line that
/// matched, which is 5.
#[test]
fn a_filtered_poll_names_the_newest_it_looked_at() {
    let (mut writer, reader) = ring(100);
    for seq in 1..=20 {
        let level = if seq == 5 { Level::Warn } else { Level::Info };
        writer.push(line(2, level, 1));
    }
    let read = reader.read(&Query {
        level: Level::Warn,
        ..query(after(5))
    });
    assert_eq!(seqs(&read), Vec::<u64>::new());
    assert!(!read.more());
    assert_eq!(read.newest(), Some(Seq::new(20)));
    let read = reader.read(&Query {
        level: Level::Warn,
        ..query(after(4))
    });
    assert_eq!(seqs(&read), [5]);
}

/// A case of the filters: the level, `since_ms`, `until_ms`, and the seqs of the read.
type Case = (Level, Option<u64>, Option<u64>, &'static [u64]);

/// The filters read the time and the level of each entry by hand-written cases: lines at 10, 20, 20
/// and 30 ms, at `Error`, `Warn`, `Info` and `Debug`. Breaks: R1, `until` taken as inclusive, and
/// the line at 30 comes; R9, the level filter turned around.
#[test]
fn the_filters_take_the_time_and_the_level_of_each_line() {
    let (mut writer, reader) = ring(100);
    for (level, at_ms) in [
        (Level::Error, 10),
        (Level::Warn, 20),
        (Level::Info, 20),
        (Level::Debug, 30),
    ] {
        writer.push(line(2, level, at_ms));
    }
    let cases: [Case; 4] = [
        (Level::Trace, Some(20), Some(30), &[3, 2]),
        (Level::Warn, None, None, &[2, 1]),
        (Level::Trace, None, Some(20), &[1]),
        (Level::Trace, Some(31), None, &[]),
    ];
    for (level, since_ms, until_ms, expected) in cases {
        let read = reader.read(&Query {
            level,
            since_ms: since_ms.map(crate::unsigned::unsigned_millis),
            until_ms: until_ms.map(crate::unsigned::unsigned_millis),
            ..query(Anchor::Newest)
        });
        assert_eq!(seqs(&read), expected, "{level:?} {since_ms:?} {until_ms:?}");
    }
}

/// The cursor for the next poll moves past each line that a read looked at, on a ring of seqs 1 to
/// 10. Breaks: `newer` as the last line of each page, and a poll after the newest line moves back.
#[test]
fn newer_names_the_cursor_of_the_next_poll() {
    let (_writer, reader) = ring(100);
    assert_eq!(reader.read(&query(Anchor::Newest)).newer(), None);
    assert_eq!(reader.read(&query(after(4))).newer(), Some(Seq::new(4)));
    let (mut writer, reader) = ring(100);
    for _ in 0..10 {
        writer.push(line(2, Level::Info, 1));
    }
    let three = Limit::new(3).unwrap();
    let cases = [
        (after(0), three, Some(3)),
        (after(8), three, Some(10)),
        (after(12), three, Some(12)),
        (Anchor::Newest, three, Some(10)),
        (before(8), Limit::new(2).unwrap(), Some(7)),
        (before(1), three, None),
    ];
    for (anchor, limit, expected) in cases {
        let read = reader.read(&Query {
            limit,
            ..query(anchor)
        });
        assert_eq!(read.newer().map(Seq::value), expected, "{anchor:?}");
    }
}

/// A snapshot gives the epoch, the lines lost and whether the writer stopped, as they are. With a
/// reader holding the ring, 256 lines wait and 44 are lost, and the writer ends in a panic with its
/// backlog: 300 lost, stopped, epoch 7. The control: 3 lines, none lost, not stopped. Break:
/// `stopped` read as false, or `lost` as 0.
#[test]
fn a_snapshot_says_what_the_ring_lost_and_whether_it_stopped() {
    let (mut writer, reader) = ring(100);
    for _ in 0..3 {
        writer.push(line(2, Level::Info, 1));
    }
    let read = reader.read(&query(Anchor::Newest));
    assert_eq!(
        (
            read.lost(),
            read.stopped(),
            read.epoch().value(),
            read.lines().len()
        ),
        (0, false, 7, 3)
    );

    let (mut writer, reader) = ring(100);
    let hold = reader.hold();
    let ended = std::thread::spawn(move || {
        let busy = (0..300)
            .filter(|_| writer.push(line(2, Level::Info, 1)) == Pushed::Busy)
            .count();
        assert_eq!(busy, 44);
        panic!("a test writer panics with a backlog");
    })
    .join();
    assert!(ended.is_err());
    drop(hold);
    let read = reader.read(&query(Anchor::Newest));
    assert_eq!(
        (
            read.lost(),
            read.stopped(),
            read.epoch().value(),
            read.lines().len()
        ),
        (300, true, 7, 0)
    );
}

/// A read takes a lock that a panic of the writer poisoned. The writer of a ring of 3 lines panics
/// while it evicts seq 1 for a fourth line, and a reader holds the ring while the writer closes, so
/// the poison stays. The read gives seqs 3 and 2, and says that the writer stopped. Break: a read
/// that gives an empty snapshot on a poisoned lock.
#[test]
fn a_read_takes_a_poisoned_ring() {
    /// The writer of the thread, which waits for the test before it closes.
    struct Late {
        writer: Option<Writer>,
        ready: std::sync::mpsc::Sender<()>,
        go: std::sync::mpsc::Receiver<()>,
    }
    impl Drop for Late {
        fn drop(&mut self) {
            let _ = self.ready.send(());
            let _ = self.go.recv();
            drop(self.writer.take());
        }
    }
    let (mut writer, reader) = ring(3);
    for _ in 0..3 {
        writer.push(line(2, Level::Info, 1));
    }
    let (ready, waiting) = std::sync::mpsc::channel();
    let (go, gone) = std::sync::mpsc::channel();
    let thread = std::thread::spawn(move || {
        let mut late = Late {
            writer: Some(writer),
            ready,
            go: gone,
        };
        let writer = late.writer.as_mut().unwrap();
        writer.fail_at = Some(Point::Evicted);
        writer.push(line(2, Level::Info, 1));
    });
    waiting.recv().unwrap();
    let hold = reader.hold();
    go.send(()).unwrap();
    assert!(thread.join().is_err());
    drop(hold);
    assert!(reader.ring.lines.is_poisoned());
    let read = reader.read(&query(Anchor::Newest));
    assert_eq!(seqs(&read), [3, 2]);
    assert!(read.stopped());
}

/// The limits that a read takes.
#[test]
fn a_limit_is_from_one_to_one_thousand() {
    assert_eq!(Limit::new(0), None);
    assert_eq!(Limit::new(1).map(Limit::value), Some(1));
    assert_eq!(Limit::new(1000).map(Limit::value), Some(1000));
    assert_eq!(Limit::new(1001), None);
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

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }

    /// A seq near the lines of the ring, or at an edge.
    fn seq(&mut self, newest: u64) -> u64 {
        match self.below(6) {
            0 => [0, 1, u64::MAX, u64::MAX - 1][usize::try_from(self.below(4)).unwrap()],
            _ => self.below(newest + 4),
        }
    }

    fn time(&mut self) -> Option<u64> {
        (self.below(3) == 0).then(|| self.below(40))
    }
}

const LEVELS: [Level; 5] = [
    Level::Error,
    Level::Warn,
    Level::Info,
    Level::Debug,
    Level::Trace,
];

/// One line of the model: its seq, its time, its level and its cost.
type Line = (u64, u64, Level, usize);

/// What the read of `query` gives, written apart from the code: the lines that match, selected by
/// comparing each seq with the cursor, in the order of the read, taken while fewer than the
/// limit and fewer than `bound` octets are taken.
fn model(held: &[Line], query: &Query, bound: usize) -> (Vec<u64>, bool, u64, bool) {
    let (anchor, reset) = match query.anchor {
        Anchor::After(cursor) | Anchor::Before(cursor) if cursor.epoch() != EPOCH => {
            (Anchor::Newest, true)
        }
        anchor => (anchor, false),
    };
    let matches = |&&(_, at, level, _): &&Line| {
        level <= query.level
            && query
                .since_ms
                .is_none_or(|since| crate::unsigned::unsigned_millis(at) >= since)
            && query
                .until_ms
                .is_none_or(|until| crate::unsigned::unsigned_millis(at) < until)
    };
    let found: Vec<&Line> = match anchor {
        Anchor::Newest => held.iter().rev().filter(matches).collect(),
        Anchor::Before(cursor) => held
            .iter()
            .rev()
            .filter(|line| line.0 < cursor.seq().value())
            .filter(matches)
            .collect(),
        Anchor::After(cursor) => held
            .iter()
            .filter(|line| line.0 > cursor.seq().value())
            .filter(matches)
            .collect(),
    };
    let gap = match (anchor, held.first()) {
        (Anchor::After(cursor), Some(oldest)) => {
            let missing = u128::from(oldest.0) - 1;
            u64::try_from(missing.saturating_sub(u128::from(cursor.seq().value()))).unwrap()
        }
        _ => 0,
    };
    let mut taken = Vec::new();
    let mut octets = 0;
    for line in &found {
        if taken.len() == usize::from(query.limit.value()) || octets >= bound {
            break;
        }
        octets += line.3;
        taken.push(line.0);
    }
    let more = found.len() > taken.len();
    (taken, more, gap, reset)
}

/// Reads follow the model through random rings and queries: levels, times that repeat and step
/// back, every anchor, cursors of another run, below the oldest and past the newest, limits from 1
/// to 20, and a bound of 2048 octets. Breaks: `until` taken as inclusive; `After` from the line of
/// the cursor; `Before` that gives the line of the cursor; `more` as a full limit; the level filter
/// turned around.
#[test]
fn reads_follow_the_model() {
    for seed in 1..=1024_u64 {
        let mut random = Seeded(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let (mut writer, reader) = ring(16);
        let pushes = random.below(40);
        for _ in 0..pushes {
            let level = LEVELS[usize::try_from(random.below(5)).unwrap()];
            let len = usize::try_from(1 + random.below(300)).unwrap();
            writer.push(line(len, level, random.below(40)));
        }
        let held: Vec<Line> = reader
            .ring
            .lines
            .lock()
            .unwrap()
            .entries
            .iter()
            .map(|entry| (entry.seq.value(), entry.at_ms, entry.level, entry.cost))
            .collect();
        for case in 0..50 {
            let epoch = if random.below(8) == 0 {
                Epoch::new(8)
            } else {
                EPOCH
            };
            let cursor = Cursor::new(epoch, Seq::new(random.seq(pushes)));
            let anchor = match random.below(3) {
                0 => Anchor::Newest,
                1 => Anchor::Before(cursor),
                _ => Anchor::After(cursor),
            };
            let query = Query {
                level: LEVELS[usize::try_from(random.below(5)).unwrap()],
                since_ms: random.time().map(crate::unsigned::unsigned_millis),
                until_ms: random.time().map(crate::unsigned::unsigned_millis),
                anchor,
                limit: Limit::new(u16::try_from(1 + random.below(20)).unwrap()).unwrap(),
                source: None,
                text: None,
            };
            let read = reader.read_within(&query, 2048);
            let (expected, more, gap, reset) = model(&held, &query, 2048);
            assert_eq!(
                (seqs(&read), read.more(), read.gap(), read.reset()),
                (expected, more, gap, reset),
                "seed {seed} case {case}: {query:?}"
            );
            assert_eq!(
                read.newest().map(Seq::value),
                held.last().map(|line| line.0)
            );
            assert_eq!(
                read.oldest(),
                held.first().map(|line| (Seq::new(line.0), line.1))
            );
        }
    }
}

/// The text of a cursor reads back as the cursor, over 4096 seeds of epochs and seqs from 1 to
/// `u64::MAX`. Break: a text of upper-case hex, which the read refuses.
#[test]
fn a_cursor_reads_its_own_text() {
    for seed in 1..=4096_u64 {
        let mut random = Seeded(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let epoch = Epoch::new(random.next());
        let seq = match random.below(4) {
            0 => [1, 9, 10, u64::MAX][usize::try_from(random.below(4)).unwrap()],
            _ => random.next().max(1),
        };
        let cursor = Cursor::new(epoch, Seq::new(seq));
        assert_eq!(Cursor::read(&cursor.text()), Some(cursor), "seed {seed}");
    }
}

/// The text of a cursor is canonical: one text for each cursor, by hand-written cases. Breaks: a
/// leading zero read; a seq of 0 read; upper-case hex read.
#[test]
fn a_cursor_text_is_canonical() {
    let good = [
        ("0000000000000007-12", 7, 12),
        ("ffffffffffffffff-18446744073709551615", u64::MAX, u64::MAX),
        ("00000000000000a0-1", 160, 1),
    ];
    for (text, epoch, seq) in good {
        let cursor = Cursor::read(text).unwrap();
        assert_eq!(
            (cursor.epoch().value(), cursor.seq().value()),
            (epoch, seq),
            "{text}"
        );
        assert_eq!(cursor.text(), text);
    }
    let bad = [
        "0000000000000007-0",
        "0000000000000007-012",
        "0000000000000007-+12",
        "0000000000000007- 12",
        "0000000000000007-12-1",
        "0000000000000007-12 ",
        "0000000000000007-18446744073709551616",
        "0000000000000007-",
        "0000000000000007",
        "000000000000007-12",
        "00000000000000007-12",
        "000000000000000A-12",
        "0000000000000007_12",
        "000000000000000é-1",
        "0000000000000007-1é",
        "",
        "ffffffffffffffff-184467440737095516150",
    ];
    for text in bad {
        assert_eq!(Cursor::read(text), None, "{text:?}");
    }
}

/// A mangled text of a cursor never panics, and reads only where it is the text of the cursor it
/// reads as, over 4096 seeds of cuts, insertions and replacements of octets. Break: a read that
/// indexes the text, and panics on a short one.
#[test]
fn a_mangled_cursor_never_panics() {
    let pieces = ["-", "0", "9", "a", "f", "g", "A", "é", " ", "+", "\u{0}"];
    for seed in 1..=4096_u64 {
        let mut random = Seeded(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let mut text =
            Cursor::new(Epoch::new(random.next()), Seq::new(random.next().max(1))).text();
        for _ in 0..1 + random.below(3) {
            let at = usize::try_from(random.below(u64::try_from(text.len() + 1).unwrap())).unwrap();
            let at = (0..=at)
                .rev()
                .find(|&at| text.is_char_boundary(at))
                .unwrap();
            let piece = pieces
                [usize::try_from(random.below(u64::try_from(pieces.len()).unwrap())).unwrap()];
            match random.below(3) {
                0 => text.truncate(at),
                1 => text.insert_str(at, piece),
                _ => {
                    let end = text[at..].chars().next().map_or(at, |c| at + c.len_utf8());
                    text.replace_range(at..end, piece);
                }
            }
        }
        if let Some(cursor) = Cursor::read(&text) {
            assert_eq!(cursor.text(), text, "seed {seed}");
        }
    }
}

thread_local! {
    /// The capacity of the scratch of the search of a text, at the lock and at the end of the last
    /// read of this thread.
    pub(super) static SCRATCH: std::cell::Cell<Option<(usize, usize)>> =
        const { std::cell::Cell::new(None) };
}

/// A line of exactly the octets of `text`, at `Info`, with the target `target`.
fn said(text: &[u8], target: &str) -> NewLine {
    NewLine {
        at_ms: crate::unsigned::unsigned_millis(1),
        level: Level::Info,
        target: target.into(),
        place: None,
        line: Arc::new(text.to_vec()),
    }
}

/// The newest lines that match `source` and `text`, by the words a query gives.
fn found(reader: &Reader, source: &str, text: &str) -> Vec<u64> {
    seqs(&reader.read(&Query {
        source: Source::new(source),
        text: Text::new(text),
        ..query(Anchor::Newest)
    }))
}

/// A text matches the letters A to Z in either case, and every other character only itself; the
/// line end is not part of the line. Breaks: a search with case, where `REFUSED` misses line 1; a
/// fold of every letter, where `ärger` takes line 3; the line end searched, where `here\n` takes
/// line 2.
#[test]
fn a_text_matches_a_to_z_in_either_case_alone() {
    let (mut writer, reader) = ring(100);
    for text in [
        &b"listener REFUSED a peer\n"[..],
        b"nothing here\n",
        "\u{c4}rger\n".as_bytes(),
        "\u{e4}rger\n".as_bytes(),
    ] {
        writer.push(said(text, "t"));
    }
    assert_eq!(found(&reader, "", "refused"), [1]);
    assert_eq!(found(&reader, "", "REFUSED"), [1]);
    assert_eq!(found(&reader, "", "Refused A Peer"), [1]);
    assert_eq!(found(&reader, "", "\u{e4}rger"), [4]);
    assert_eq!(found(&reader, "", "\u{c4}RGER"), [3]);
    assert_eq!(found(&reader, "", "here\n"), Vec::<u64>::new());
    assert_eq!(found(&reader, "", "nothing here"), [2]);
}

/// A source keeps its target and each target under it at `::`, with case. Breaks: a bare prefix,
/// where `tadoru` takes `tadoru_core`; no rule of `::`, where `tadoru` misses
/// `tadoru::listeners`; a search with no case, where `Tadoru` takes three lines.
#[test]
fn a_source_keeps_its_target_and_the_targets_under_it() {
    let (mut writer, reader) = ring(100);
    for target in ["tadoru", "tadoru::listeners", "tadoru_core", "api::logs"] {
        writer.push(said(b"a line\n", target));
    }
    assert_eq!(found(&reader, "tadoru", ""), [2, 1]);
    assert_eq!(found(&reader, "tadoru::listeners", ""), [2]);
    assert_eq!(found(&reader, "tadoru_core", ""), [3]);
    assert_eq!(found(&reader, "api", ""), [4]);
    assert_eq!(found(&reader, "Tadoru", ""), Vec::<u64>::new());
    assert_eq!(found(&reader, "tadoru::listen", ""), Vec::<u64>::new());
    assert_eq!(found(&reader, "", ""), [4, 3, 2, 1]);
}

/// The source, the text and the level all hold together. Break: an `||` for one of them.
#[test]
fn both_filters_go_with_the_level() {
    let (mut writer, reader) = ring(100);
    for (level, target, text) in [
        (Level::Warn, "tadoru::doors", "the door is refused\n"),
        (Level::Info, "tadoru::doors", "the door is refused\n"),
        (Level::Warn, "api", "the door is refused\n"),
        (Level::Warn, "tadoru::doors", "the door serves\n"),
        (Level::Error, "tadoru", "REFUSED at the start\n"),
    ] {
        let mut new = said(text.as_bytes(), target);
        new.level = level;
        writer.push(new);
    }
    let read = reader.read(&Query {
        level: Level::Warn,
        source: Source::new("tadoru"),
        text: Text::new("refused"),
        ..query(Anchor::Newest)
    });
    assert_eq!(seqs(&read), [5, 1]);
}

/// Pages walked under a filter, with `before` from the oldest line of each page and with `after`
/// from `newer`, hold each matching line once, in order, also with a bound of octets that cuts the
/// pages. Breaks: the source and the text left out of the match of a read before a cursor, where
/// the second page holds lines that do not match; a search with case, where no page holds a line.
#[test]
fn pages_under_a_filter_hold_each_match_once() {
    let (mut writer, reader) = ring(1000);
    let mut matching = Vec::new();
    for seq in 1..=300_u64 {
        let (target, text) = match seq % 7 {
            0 => ("tadoru::doors", "the door is Refused"),
            3 => ("tadoru::doors", "the door serves"),
            5 => ("api", "refused by the api"),
            _ => ("tadoru", "something else"),
        };
        writer.push(said(format!("{text} {seq}\n").as_bytes(), target));
        if seq % 7 == 0 {
            matching.push(seq);
        }
    }
    let filtered = |anchor, limit| Query {
        source: Source::new("tadoru"),
        text: Text::new("REFUSED"),
        limit: Limit::new(limit).unwrap(),
        ..query(anchor)
    };
    for bound in [Ring::SNAPSHOT_BYTES, 60] {
        let mut walked = Vec::new();
        let mut read = reader.read_within(&filtered(Anchor::Newest, 4), bound);
        loop {
            walked.extend(seqs(&read));
            if !read.more() {
                break;
            }
            let oldest = read.lines().last().unwrap().seq();
            read = reader.read_within(&filtered(before(oldest.value()), 4), bound);
        }
        walked.reverse();
        assert_eq!(walked, matching, "before, bound {bound}");

        let mut polled = Vec::new();
        let mut cursor = 0;
        loop {
            let read = reader.read_within(&filtered(after(cursor), 3), bound);
            polled.extend(seqs(&read));
            let newer = read.newer().unwrap().value();
            if !read.more() {
                assert_eq!(newer, 300, "the last poll names the newest line");
                break;
            }
            cursor = newer;
        }
        assert_eq!(polled, matching, "after, bound {bound}");
    }
}

/// A source that no line names gives an empty page that looked at each line, so the next poll
/// starts past them. Break: `newer` as the last line that matched, which is none.
#[test]
fn a_source_that_no_line_names_reads_an_empty_page() {
    let (mut writer, reader) = ring(100);
    for _ in 0..10 {
        writer.push(said(b"a line\n", "tadoru"));
    }
    for anchor in [Anchor::Newest, after(0)] {
        let read = reader.read(&Query {
            source: Source::new("nobody"),
            ..query(anchor)
        });
        assert_eq!(seqs(&read), Vec::<u64>::new(), "{anchor:?}");
        assert!(!read.more(), "{anchor:?}");
        assert_eq!(read.newer(), Some(Seq::new(10)), "{anchor:?}");
    }
}

/// A line that is not UTF-8 matches on each side of its bad octet and never across it, as the page
/// shows that octet as U+FFFD. A line that the ring cut matches in the part that it kept, its mark
/// included. Breaks: a lossy copy, where `c\u{fffd}d` matches; no search where the line is not
/// UTF-8, where `abc` misses.
#[test]
fn a_bad_octet_and_a_cut_bound_the_match() {
    let (mut writer, reader) = ring(100);
    writer.push(said(b"abc\xffdef\n", "t"));
    assert_eq!(found(&reader, "", "ABC"), [1]);
    assert_eq!(found(&reader, "", "def"), [1]);
    assert_eq!(found(&reader, "", "cd"), Vec::<u64>::new());
    assert_eq!(found(&reader, "", "c\u{fffd}d"), Vec::<u64>::new());

    let (mut writer, reader) = ring(100);
    let mut long = b"needle at the start ".to_vec();
    long.resize(70 << 10, b'x');
    long.extend_from_slice(b" needle at the end\n");
    writer.push(said(&long, "t"));
    assert_eq!(found(&reader, "", "needle at the start"), [1]);
    assert_eq!(found(&reader, "", "needle at the end"), Vec::<u64>::new());
    assert_eq!(found(&reader, "", "[CUT AT 64 KIB]"), [1]);
}

/// The scratch of the search of a text has room for the longest line of the ring before the lock,
/// so it never grows under the lock: a line of exactly the cut, shared, and a line past it, cut.
/// Breaks: a scratch made empty, where its capacity grows; a scratch of the cut less one.
#[test]
fn the_scratch_never_grows_under_the_lock() {
    let (mut writer, reader) = ring(100);
    let cut = 64 << 10;
    let mut whole = Vec::with_capacity(cut);
    whole.resize(cut, b'y');
    writer.push(NewLine {
        line: Arc::new(whole),
        ..said(b"", "t")
    });
    let mut longer = vec![b'y'; cut + 5];
    longer.push(b'\n');
    writer.push(said(&longer, "t"));
    SCRATCH.set(None);
    let read = reader.read(&Query {
        text: Text::new("zz"),
        ..query(Anchor::Newest)
    });
    assert!(seqs(&read).is_empty());
    let (at_lock, at_end) = SCRATCH.get().unwrap();
    assert_eq!((at_lock, at_end), (cut, cut));
}

/// The search follows a slow reference over 10,000 seeded lines and texts: each valid run of the
/// line without its line end, searched by every window in ASCII with no case. The octets are
/// letters in both cases, a letter outside ASCII in both cases, a bad octet and a line end.
/// Break: a search with case.
#[test]
fn the_search_follows_a_slow_reference() {
    const OCTETS: [&[u8]; 8] = [
        b"a",
        b"A",
        b"b",
        b"B",
        "\u{c4}".as_bytes(),
        "\u{e4}".as_bytes(),
        b"\xff",
        b"\n",
    ];
    const LETTERS: [&str; 6] = ["a", "A", "b", "B", "\u{c4}", "\u{e4}"];
    let mut random = Seeded(0x5eed_1234_abcd_0001);
    let mut scratch = Vec::with_capacity(64);
    let mut hits = 0;
    for case in 0..10_000 {
        let mut line = Vec::new();
        for _ in 0..random.below(12) {
            line.extend_from_slice(OCTETS[usize::try_from(random.below(8)).unwrap()]);
        }
        let mut asked = String::new();
        for _ in 0..=random.below(3) {
            asked.push_str(LETTERS[usize::try_from(random.below(6)).unwrap()]);
        }
        let text = Text::new(&asked).unwrap();
        let shown = line.strip_suffix(b"\n").unwrap_or(&line);
        let reference = shown.utf8_chunks().any(|chunk| {
            chunk
                .valid()
                .as_bytes()
                .windows(asked.len())
                .any(|window| window.eq_ignore_ascii_case(asked.as_bytes()))
        });
        hits += usize::from(reference);
        assert_eq!(
            text.found(&line, &mut scratch),
            reference,
            "case {case}: {line:?} {asked:?}"
        );
    }
    assert!(hits > 1000, "the cases hold too few matches: {hits}");
}
