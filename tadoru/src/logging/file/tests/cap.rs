//! The cap, the prune by days and the floor of free room (task 10). Each wait has a bound, and
//! each change of a clock, of the room or of the limits sits between two barriers.

use super::*;
use crate::logging::file::room::{Notice, Space, Stop};

fn limits(bytes: u64, days: u32) -> Limits {
    Limits {
        bytes,
        days: NonZeroU32::new(days).unwrap(),
    }
}

/// A file of an earlier run for the day `days`, of `size` octets that end with a line end.
fn old(root: &Path, days: i64, size: usize) {
    let logs = root.join("logs");
    if !logs.exists() {
        std::fs::create_dir(&logs).unwrap();
        std::fs::set_permissions(&logs, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let text = format!("{}\n", "x".repeat(size - 1));
    file_at(&logs.join(named(days)), &text, 0o600);
}

/// A file system with octets as its blocks: 10 000 of them, so the floor is 500.
fn free(avail: u64) -> Space {
    Space {
        avail,
        frsize: 1,
        blocks: 10_000,
    }
}

impl Sink {
    fn exists(&self, days: i64) -> bool {
        std::fs::symlink_metadata(self.logs().join(named(days))).is_ok()
    }

    /// The days of the managed files on disk.
    fn days_on_disk(&self) -> Vec<i64> {
        let mut days: Vec<i64> = std::fs::read_dir(self.logs())
            .unwrap()
            .filter_map(|entry| Day::parse(entry.ok()?.file_name().to_str()?))
            .map(|day| day.0)
            .collect();
        days.sort_unstable();
        days
    }

    /// The sum of the sizes of the managed files on disk.
    fn size_on_disk(&self) -> u64 {
        self.days_on_disk()
            .into_iter()
            .map(|days| {
                std::fs::metadata(self.logs().join(named(days)))
                    .unwrap()
                    .len()
            })
            .sum()
    }

    fn ms(&self, ms: u64) {
        self.clock.ms.store(ms, Ordering::SeqCst);
    }

    /// The events of the log that the worker wrote.
    fn trace(&self) -> String {
        String::from_utf8_lossy(&self.hooks.trace.lock().unwrap()).into_owned()
    }

    /// The warnings among them.
    fn warns(&self) -> usize {
        self.trace()
            .lines()
            .filter(|line| line.contains(" WARN "))
            .count()
    }

    /// The total of the worker at the last barrier.
    fn total(&self) -> Option<u64> {
        *self.hooks.totals.lock().unwrap().last().unwrap()
    }

    fn noticed(&self) -> Vec<Notice> {
        self.hooks.noticed.lock().unwrap().clone()
    }

    fn queries(&self) -> u64 {
        self.hooks.space_queries.load(Ordering::SeqCst)
    }
}

/// A line of `size` octets with its line end.
fn of_size(size: usize) -> String {
    "y".repeat(size - 1)
}

/// `Day::parse` reads each name that `Day::name` writes, and no other. Break: a parse without the
/// check that the name reads back.
#[test]
fn the_name_of_a_day_reads_back() {
    for days in [0, 1, 59, 19_000, 20_000, LAST_DAY] {
        assert_eq!(Day::parse(&named(days)), Some(Day(days)), "{days}");
    }
    for name in [
        "tadoru-2026-1-1.log",
        "tadoru-2026-02-30.log",
        "tadoru-2026-01-01.log.1",
        "tadoru-+202-01-01.log",
        "tadoru-1969-12-31.log",
        "tadoru-2026-01-01-01.log",
        "xtadoru-2026-01-01.log",
        "notes.txt",
        "tadoru-.log",
    ] {
        assert_eq!(Day::parse(name), None, "{name}");
    }
}

/// The floor is a twentieth of the file system and at most 256 MiB, and figures of no use are a
/// failed query. The query of a real file system reads. Break: a floor with no top.
#[test]
fn the_floor_of_free_room() {
    assert_eq!(free(600).above_floor(), Ok(100));
    assert_eq!(free(500).above_floor(), Ok(0));
    assert_eq!(free(499).above_floor(), Err(Stop::Floor));
    let large = Space {
        avail: 300 << 20,
        frsize: 1,
        blocks: 100 << 30,
    };
    assert_eq!(large.above_floor(), Ok(44 << 20), "a floor of 256 MiB");
    for figures in [
        Space {
            avail: u64::MAX,
            frsize: 2,
            blocks: 1,
        },
        Space {
            avail: 1,
            frsize: 2,
            blocks: u64::MAX,
        },
        Space {
            avail: 1,
            frsize: 0,
            blocks: 1,
        },
        Space {
            avail: 1,
            frsize: 1,
            blocks: 0,
        },
    ] {
        assert_eq!(figures.above_floor(), Err(Stop::Query), "{figures:?}");
    }
    let root = tempfile::tempdir().unwrap();
    let dir = LogDir::open(root.path(), &Hooks::default()).unwrap();
    let real = Space::of(&dir).unwrap();
    assert!(real.frsize > 0 && real.blocks > 0, "{real:?}");
    assert_ne!(real.above_floor(), Err(Stop::Query), "{real:?}");
    assert!(real.avail <= real.blocks, "{real:?}");
}

/// Old files of three days and the lines of today past the cap: after each barrier the files on
/// disk are at most the cap and match the total of the worker, the oldest go first, and the file
/// of the day grows. Break: the cap checked without the octets of the line.
#[test]
fn the_total_never_passes_the_cap() {
    let sink = sink_at(
        |root| {
            for days in [18_997, 18_998, 18_999] {
                old(root, days, 20_000);
            }
        },
        Hooks::default(),
        19_000,
        limits(64_000, 3650),
    );
    let line = of_size(1_000);
    for sent in 1..=40_u64 {
        sink.line(&line);
        assert!(sink.barrier(), "line {sent}");
        let on_disk = sink.size_on_disk();
        assert!(on_disk <= 64_000, "line {sent}: {on_disk}");
        assert_eq!(sink.total(), Some(on_disk), "line {sent}");
        let expected: &[i64] = match sent {
            1..=4 => &[18_997, 18_998, 18_999, 19_000],
            5..=24 => &[18_998, 18_999, 19_000],
            _ => &[18_999, 19_000],
        };
        assert_eq!(sink.days_on_disk(), expected, "line {sent}");
    }
    assert_eq!(sink.read(19_000).len(), 40_000);
    assert_eq!(sink.count(|counts| &counts.deleted), 2);
    assert_eq!(sink.count(|counts| &counts.full), 0);
}

/// New limits apply the cap at once, before any line: the oldest file goes. A file of the day
/// alone past the cap stops the day, with a warning, and the older files stay, because no deletion
/// brings the total under the cap (review LC10-P-006). Break: the cap of new
/// limits left to the next line.
#[test]
fn a_lowered_cap_applies_at_once() {
    let sink = sink_at(
        |root| {
            old(root, 18_998, 10_000);
            old(root, 18_999, 10_000);
        },
        Hooks::default(),
        19_000,
        limits(1 << 30, 3650),
    );
    sink.line("today");
    assert!(sink.barrier());
    sink.limits(limits(15_000, 3650));
    assert!(sink.barrier());
    assert_eq!(sink.days_on_disk(), [18_999, 19_000]);
    assert_eq!(sink.total(), Some(10_006));
    assert_eq!(sink.count(|counts| &counts.deleted), 1);
    assert!(sink.noticed().is_empty());

    sink.limits(limits(3, 3650));
    assert!(sink.barrier());
    assert_eq!(sink.days_on_disk(), [18_999, 19_000]);
    assert_eq!(sink.noticed(), [Notice::Stopped(Stop::Cap)]);
    assert!(
        sink.trace()
            .contains("no deletion of an older file can make room"),
        "true words where the older files stay (review LC10-004)"
    );
    sink.line("more");
    assert!(!sink.barrier());
    assert_eq!(sink.count(|counts| &counts.full), 1);
    assert_eq!(sink.read(19_000), "today\n");
}

/// A deletion that fails stops the day without a try at each line, and the next day writes
/// again, once the warning of the stop and the latest change after it went out. Break: the
/// deletion tried again at each line.
#[test]
fn a_deletion_that_fails_stops_the_day() {
    let hooks = Hooks::default();
    *hooks.unlink_fails.lock().unwrap() = Some(Errno::ACCESS);
    let sink = sink_at(
        |root| old(root, 18_999, 100),
        hooks,
        19_000,
        limits(150, 3650),
    );
    let line = of_size(30);
    sink.line(&line);
    assert!(sink.barrier());
    for _ in 0..3 {
        sink.line(&line);
    }
    assert!(!sink.barrier());
    assert_eq!(sink.count(|counts| &counts.full), 3);
    assert_eq!(sink.hooks.unlink_tries.load(Ordering::SeqCst), 1);
    assert_eq!(sink.noticed(), [Notice::Stopped(Stop::Delete)]);
    let trace = sink.trace();
    assert!(
        trace.contains(&named(18_999)) && trace.contains("Permission denied"),
        "the file and the error (review LC10-A-005): {trace}"
    );
    assert!(sink.exists(18_999));

    *sink.hooks.unlink_fails.lock().unwrap() = None;
    sink.day(19_001);
    sink.line(&line);
    assert!(sink.barrier());
    assert!(!sink.exists(18_999), "the next day deletes it");
    assert_eq!(sink.read(19_001).len(), 30);
    assert_eq!(
        sink.noticed(),
        [Notice::Stopped(Stop::Delete)],
        "one a minute"
    );
    sink.ms(60_000);
    assert!(sink.barrier());
    assert_eq!(
        sink.noticed(),
        [Notice::Stopped(Stop::Delete), Notice::Writing]
    );
}

/// A disk under the floor keeps the lines out for a minute of the monotonic clock, with no query
/// in that minute and the day unchanged, and the next line after it is written (LG-A-019, review
/// LC10-P-004). Break: a pause that only a new day ends.
#[test]
fn the_floor_stops_the_file_and_lets_it_go() {
    let hooks = Hooks::default();
    hooks.set_space(Ok(free(100)));
    let sink = sink_at(|_| {}, hooks, 19_000, WIDE);
    sink.line("under");
    sink.line("still under");
    assert!(!sink.barrier());
    assert_eq!(sink.queries(), 1);
    assert_eq!(sink.noticed(), [Notice::Stopped(Stop::Floor)]);

    sink.hooks.set_space(Ok(PLENTY));
    sink.ms(59_999);
    sink.line("in the pause");
    assert!(!sink.barrier());
    assert_eq!(sink.queries(), 1);
    sink.ms(60_000);
    sink.line("back");
    assert!(sink.barrier());
    assert_eq!(sink.queries(), 2);
    assert_eq!(sink.read(19_000), "back\n");
    assert_eq!(sink.count(|counts| &counts.full), 3);
    assert_eq!(
        sink.noticed(),
        [Notice::Stopped(Stop::Floor), Notice::Writing]
    );
}

/// A line larger than the room above the floor stays out alone, and a smaller one at the same
/// moment goes in, each with the pending line end of a repair (LG-C-004, review LC10-P-005).
/// Break: the octets of the pending line end left out of the check.
#[test]
fn a_line_larger_than_the_room_above_the_floor() {
    let hooks = Hooks::default();
    hooks.set_space(Ok(free(600)));
    let sink = sink_at(
        |root| {
            old(root, 18_000, 10);
            file_at(&root.join("logs").join(named(19_000)), "partial", 0o600);
        },
        hooks,
        19_000,
        WIDE,
    );
    // A line of 100 octets, and the line end of the repair: 101, over the room of 100.
    sink.line(&of_size(100));
    assert!(!sink.barrier());
    assert_eq!(sink.read(19_000), "partial");
    sink.line(&of_size(99));
    assert!(sink.barrier());
    assert_eq!(sink.read(19_000), format!("partial\n{}\n", of_size(99)));
    assert_eq!(sink.queries(), 2, "no pause");
    assert_eq!(sink.count(|counts| &counts.too_large), 1);
    assert_eq!(sink.count(|counts| &counts.full), 0);
    assert_eq!(sink.total(), Some(10 + 7 + 100));
}

/// A query of the room that fails keeps the line out, pauses for a minute, and is tried again
/// until it reads (Q2, review LC10-P-003). Break: a failed query that lets the line go.
#[test]
fn a_failed_query_of_room_keeps_lines_out() {
    let hooks = Hooks::default();
    hooks.set_space(Err(Errno::IO));
    let sink = sink_at(|_| {}, hooks, 19_000, WIDE);
    sink.line("one");
    sink.line("two");
    assert!(!sink.barrier());
    assert_eq!(sink.queries(), 1);
    sink.ms(60_000);
    sink.line("three");
    assert!(!sink.barrier());
    assert_eq!(sink.queries(), 2);
    assert_eq!(sink.read(19_000), "");
    sink.hooks.set_space(Ok(PLENTY));
    sink.ms(120_000);
    sink.line("four");
    assert!(sink.barrier());
    assert_eq!(sink.read(19_000), "four\n");
    assert_eq!(sink.count(|counts| &counts.full), 3);
    assert_eq!(
        sink.noticed(),
        [Notice::Stopped(Stop::Query), Notice::Writing]
    );
}

/// The clock steps from 1970 to a day 20 000 days later, with 7 days to keep: the file of day 0
/// stays, because this run wrote it (LG-A-022, review LC10-P-010). Break: no exception for the
/// files of this run.
#[test]
fn a_clock_that_steps_from_1970_keeps_the_file_of_this_run() {
    let sink = sink_at(|_| {}, Hooks::default(), 0, limits(1 << 30, 7));
    sink.line("in 1970");
    assert!(sink.barrier());
    sink.day(20_000);
    sink.line("today");
    assert!(sink.barrier());
    assert_eq!(sink.days_on_disk(), [0, 20_000]);
    assert_eq!(sink.read(0), "in 1970\n");
}

/// The files of an earlier run, days 1 to 10, and a clock at day 20 000, with 3 days to keep: the
/// prune at the start counts from the newest file, so days 8 to 10 stay (review LC10-P-008).
/// Break: the prune of the start after the file of the day opens.
#[test]
fn the_prune_counts_from_the_newest_file() {
    let sink = sink_at(
        |root| {
            for days in 1..=10 {
                old(root, days, 10);
            }
        },
        Hooks::default(),
        20_000,
        limits(1 << 30, 3),
    );
    sink.line("today");
    assert!(sink.barrier());
    assert_eq!(sink.days_on_disk(), [8, 9, 10, 20_000]);
    assert_eq!(sink.count(|counts| &counts.deleted), 7);
    assert_eq!(sink.total(), Some(36));
}

/// A new day reads the inventory and prunes: the files of an earlier run older than two days go,
/// and the file of this run stays. Break: the prune at the start alone.
#[test]
fn a_new_day_runs_the_prune() {
    let sink = sink_at(
        |root| {
            old(root, 18_997, 10);
            old(root, 18_998, 10);
        },
        Hooks::default(),
        18_999,
        limits(1 << 30, 2),
    );
    sink.line("first");
    assert!(sink.barrier());
    assert_eq!(sink.days_on_disk(), [18_997, 18_998, 18_999]);
    sink.day(19_001);
    sink.line("second");
    assert!(sink.barrier());
    assert_eq!(sink.days_on_disk(), [18_999, 19_001]);
    assert_eq!(sink.total(), Some(6 + 7));
}

/// A write cut after part of a line, behind a pending line end that went in: the total moves by
/// the octets that went in, from `fstat`, and the next write counts its own (review LC10-P-007).
/// Break: the octets of a failed write not counted.
#[test]
fn a_cut_write_counts_its_octets() {
    let hooks = Hooks::default();
    // The pending line end, whole; then five octets of the line, and a failure.
    hooks.script([Step::Short(1), Step::Short(5), Step::Fail]);
    let sink = sink_at(
        |root| {
            old(root, 18_999, 20);
            file_at(&root.join("logs").join(named(19_000)), "abc", 0o600);
        },
        hooks,
        19_000,
        WIDE,
    );
    sink.line("0123456789");
    assert!(!sink.barrier());
    assert_eq!(sink.read(19_000), "abc\n01234");
    assert_eq!(sink.total(), Some(20 + 9));
    sink.line("z");
    assert!(sink.barrier());
    assert_eq!(sink.read(19_000), "abc\n01234\nz\n");
    assert_eq!(sink.total(), Some(20 + 12));
    assert_eq!(sink.total(), Some(sink.size_on_disk()));
}

/// An `fstat` that fails after a cut write makes the sizes unknown: lines stay out until an
/// inventory, a minute later, reads them. Break: an unknown size read as zero.
#[test]
fn an_unknown_size_keeps_lines_out() {
    let hooks = Hooks::default();
    hooks.script([Step::Short(3), Step::Fail]);
    hooks.fstat_fails.store(true, Ordering::SeqCst);
    let sink = sink_at(|root| old(root, 18_999, 20), hooks, 19_000, WIDE);
    sink.line("cut here");
    sink.line("unknown");
    assert!(!sink.barrier());
    assert_eq!(sink.total(), None);
    assert_eq!(sink.count(|counts| &counts.full), 1);
    sink.hooks.fstat_fails.store(false, Ordering::SeqCst);
    sink.ms(60_000);
    sink.line("known");
    assert!(sink.barrier());
    assert_eq!(sink.read(19_000), "cut\nknown\n");
    assert_eq!(sink.total(), Some(20 + 10));
}

/// A scan that fails part way gives no total: lines stay out with no scan in the minute, and the
/// scan a minute later counts each file once (review LC10-P-007). Break: a scan that fails kept as
/// a total of what it read.
#[test]
fn a_scan_that_fails_keeps_lines_out() {
    let hooks = Hooks::default();
    hooks.scans.lock().unwrap().extend([Some(1), Some(2)]);
    let sink = sink_at(
        |root| {
            for days in [18_997, 18_998, 18_999] {
                old(root, days, 100);
            }
        },
        hooks,
        19_000,
        limits(350, 3650),
    );
    sink.line("out");
    assert!(!sink.barrier());
    assert_eq!(sink.total(), None);
    assert_eq!(sink.noticed(), [Notice::Stopped(Stop::Sizes)]);
    sink.ms(30_000);
    sink.line("still out");
    assert!(!sink.barrier());
    sink.ms(60_000);
    sink.line(&of_size(60));
    assert!(sink.barrier());
    // 300 + 60 is past 350, so the oldest goes.
    assert_eq!(sink.days_on_disk(), [18_998, 18_999, 19_000]);
    assert_eq!(sink.total(), Some(260));
    assert_eq!(sink.count(|counts| &counts.full), 2);
}

/// Inventories one after another, at new limits and at a new day, each read every file from the
/// first entry (review LC10-P-001). Break: a scan over a copy of the held descriptor, which shares
/// its offset.
#[test]
fn repeated_inventories_count_each_file_once() {
    let sink = sink_at(
        |root| {
            old(root, 18_998, 100);
            old(root, 18_999, 200);
        },
        Hooks::default(),
        19_000,
        limits(1 << 30, 3650),
    );
    sink.line("a");
    assert!(sink.barrier());
    assert_eq!(sink.total(), Some(302));
    sink.limits(limits(1 << 29, 3650));
    assert!(sink.barrier());
    assert_eq!(sink.total(), Some(302));
    sink.day(19_001);
    sink.line("b");
    assert!(sink.barrier());
    assert_eq!(sink.total(), Some(304));
    sink.limits(limits(305, 3650));
    assert!(sink.barrier());
    assert_eq!(sink.total(), Some(304));
    assert_eq!(sink.days_on_disk(), [18_998, 18_999, 19_000, 19_001]);
}

/// An entry that turned into a link between the inventory and its deletion stays, with its
/// target, and after an inventory again the next oldest file goes instead (review LC10-P-002). Break: no check before
/// `unlinkat`.
#[test]
fn an_entry_that_changed_is_not_deleted() {
    let elsewhere = tempfile::tempdir().unwrap();
    let target = elsewhere.path().join("kept");
    std::fs::write(&target, "kept\n").unwrap();
    let hooks = Hooks::default();
    let swap_target = target.clone();
    let root_cell = Arc::new(Mutex::new(PathBuf::new()));
    let root_seen = Arc::clone(&root_cell);
    *hooks.before_delete.lock().unwrap() = Some(Box::new(move |name: &str| {
        let path = root_seen.lock().unwrap().join("logs").join(name);
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(&swap_target, &path).unwrap();
    }));
    let sink = sink_at(
        |root| {
            *root_cell.lock().unwrap() = root.to_path_buf();
            old(root, 18_998, 100);
            old(root, 18_999, 100);
        },
        hooks,
        19_000,
        limits(102, 3650),
    );
    sink.line("in");
    assert!(sink.barrier());
    let link = sink.logs().join(named(18_998));
    assert!(std::fs::symlink_metadata(&link).unwrap().is_symlink());
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "kept\n");
    assert!(!sink.exists(18_999));
    assert_eq!(
        sink.hooks.excluded.lock().unwrap().as_slice(),
        [named(18_998)]
    );
    assert_eq!(sink.total(), Some(3));
}

/// Entries that are not managed files are not read, counted or deleted, under a cap that deletes
/// a managed file, and each one with the name of a day is warned of once (Q1). Break: a parse that
/// takes a name that does not read back.
#[test]
fn a_file_of_another_name_is_left_alone() {
    let elsewhere = tempfile::tempdir().unwrap();
    let target = elsewhere.path().join("target");
    std::fs::write(&target, "target\n").unwrap();
    let others = [
        "notes.txt",
        "tadoru-2026-1-1.log",
        "tadoru-2026-02-30.log",
        "tadoru-2026-01-01.log.1",
    ];
    let link_target = target.clone();
    let sink = sink_at(
        move |root| {
            old(root, 3, 50);
            let logs = root.join("logs");
            for name in others {
                file_at(&logs.join(name), "other\n", 0o600);
            }
            std::os::unix::fs::symlink(&link_target, logs.join(named(1))).unwrap();
            std::fs::create_dir(logs.join(named(2))).unwrap();
        },
        Hooks::default(),
        19_000,
        limits(40, 3650),
    );
    sink.line("hi");
    assert!(sink.barrier());
    sink.limits(limits(41, 3650));
    assert!(sink.barrier());
    assert!(!sink.exists(3), "the managed file goes");
    for name in others {
        assert_eq!(
            std::fs::read_to_string(sink.logs().join(name)).unwrap(),
            "other\n"
        );
    }
    assert!(sink.exists(1) && sink.exists(2));
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "target\n");
    let mut excluded = sink.hooks.excluded.lock().unwrap().clone();
    excluded.sort();
    assert_eq!(excluded, [named(1), named(2)], "each once");
    assert_eq!(sink.total(), Some(3));
}

/// A first write that is cut after five octets makes its day a day of this run, so a clock that
/// jumps far ahead does not prune it (review LC10-P-009). Break: a day of this run only after a
/// whole line.
#[test]
fn a_first_cut_write_keeps_the_file_of_this_run() {
    let hooks = Hooks::default();
    hooks.script([Step::Short(5), Step::Fail]);
    let sink = sink_at(|_| {}, hooks, 0, limits(1 << 30, 7));
    sink.line("0123456789");
    assert!(!sink.barrier());
    assert_eq!(sink.read(0), "01234");
    sink.day(20_000);
    sink.line("today");
    assert!(sink.barrier());
    assert_eq!(sink.days_on_disk(), [0, 20_000]);
}

/// The milliseconds of a count of hours.
const fn hours(count: u64) -> u64 {
    count * 3_600_000
}

/// A file of this run goes once its day is before the kept days and `days` times 24 hours of the
/// monotonic clock passed since its last write (decision 542, review LC10-A-001). Break: the files
/// of this run kept for the whole run.
#[test]
fn a_file_of_this_run_goes_after_its_days() {
    let sink = sink_at(|_| {}, Hooks::default(), 19_000, limits(1 << 30, 2));
    for (step, days) in (19_000..=19_003).enumerate() {
        sink.day(days);
        sink.ms(hours(24 * step as u64));
        sink.line("line");
        assert!(sink.barrier());
    }
    assert_eq!(sink.days_on_disk(), [19_002, 19_003]);
    assert_eq!(sink.count(|counts| &counts.deleted), 2);
}

/// Files of earlier runs, three days back and one named 200 days ahead, with 7 days to keep: the
/// prune counts back from today, the earlier of the two, so all four stay at the start and at the
/// next day (decision 542, review LC10-A-002). Break: the prune counted from the newest file.
#[test]
fn a_file_named_in_the_future_does_not_prune_the_past() {
    let sink = sink_at(
        |root| {
            for days in [18_997, 18_998, 18_999, 19_200] {
                old(root, days, 10);
            }
        },
        Hooks::default(),
        19_000,
        limits(1 << 30, 7),
    );
    sink.line("today");
    assert!(sink.barrier());
    sink.day(19_001);
    sink.line("next");
    assert!(sink.barrier());
    assert_eq!(
        sink.days_on_disk(),
        [18_997, 18_998, 18_999, 19_000, 19_001, 19_200]
    );
}

/// A first write cut after five octets, whose `fstat` then fails, still makes its day a day of
/// this run, so a clock that jumps far ahead does not prune it (review LC10-001). Break: a day of
/// this run only where `fstat` shows the file grew.
#[test]
fn a_cut_write_with_no_size_keeps_the_file_of_this_run() {
    let hooks = Hooks::default();
    hooks.script([Step::Short(5), Step::Fail]);
    hooks.fstat_fails.store(true, Ordering::SeqCst);
    let sink = sink_at(|_| {}, hooks, 0, limits(1 << 30, 7));
    sink.line("0123456789");
    assert!(!sink.barrier());
    sink.hooks.fstat_fails.store(false, Ordering::SeqCst);
    sink.day(20_000);
    sink.line("today");
    assert!(sink.barrier());
    assert_eq!(sink.days_on_disk(), [0, 20_000]);
    assert_eq!(sink.read(0), "01234");
}

/// The clock steps back a day while the file of day 10 is held, and new limits lower the cap with
/// no line after them: neither the held file nor the file of the clock's day goes (review
/// LC10-002). Break: the cap of new limits that keeps the held day alone.
#[test]
fn new_limits_keep_the_file_of_the_clock_day() {
    let sink = sink_at(|root| old(root, 9, 100), Hooks::default(), 10, WIDE);
    sink.line("held");
    assert!(sink.barrier());
    sink.day(9);
    sink.limits(limits(40, 3650));
    assert!(sink.barrier());
    assert_eq!(sink.days_on_disk(), [9, 10]);
    assert_eq!(sink.count(|counts| &counts.deleted), 0);
}

/// A day whose file is refused does not take the prune of the next day: the next day's file opens
/// and prunes (review LC10-A-003). Break: a prune only at the second file that this run opened.
#[test]
fn a_refused_day_does_not_skip_the_next_prune() {
    let elsewhere = tempfile::tempdir().unwrap();
    let target = elsewhere.path().join("target");
    std::fs::write(&target, "target\n").unwrap();
    let sink = sink_at(
        move |root| {
            old(root, 18_999, 10);
            std::os::unix::fs::symlink(&target, root.join("logs").join(named(19_000))).unwrap();
        },
        Hooks::default(),
        19_000,
        limits(1 << 30, 2),
    );
    sink.line("refused");
    assert!(!sink.barrier());
    assert!(
        sink.exists(18_999),
        "kept at the start: it is within two days"
    );
    sink.day(19_001);
    sink.line("next");
    assert!(sink.barrier());
    assert!(!sink.exists(18_999), "pruned at the next day");
    assert_eq!(sink.read(19_001), "next\n");
}

/// A line that cannot fit the cap even with every older file gone deletes nothing: the older file
/// stays, and the line counts as `full` (decision 540, review LC10-A-009). Break: the older files
/// deleted first.
#[test]
fn a_line_that_cannot_fit_the_cap_deletes_nothing() {
    let sink = sink_at(
        |root| {
            old(root, 18_999, 40);
            old(root, 19_000, 900);
        },
        Hooks::default(),
        19_000,
        limits(1_000, 3650),
    );
    sink.line(&of_size(120));
    assert!(!sink.barrier());
    assert_eq!(sink.days_on_disk(), [18_999, 19_000]);
    assert_eq!(sink.count(|counts| &counts.full), 1);
    assert_eq!(sink.count(|counts| &counts.deleted), 0);
    assert_eq!(sink.total(), Some(940));
}

/// New limits with fewer days prune at once, before any line (review LC10-A-010). Break: the days
/// of new limits left to the next day.
#[test]
fn new_limits_with_fewer_days_prune_at_once() {
    let sink = sink_at(
        |root| {
            for days in 18_995..=18_999 {
                old(root, days, 10);
            }
        },
        Hooks::default(),
        19_000,
        WIDE,
    );
    sink.line("today");
    assert!(sink.barrier());
    sink.limits(limits(1 << 30, 2));
    assert!(sink.barrier());
    assert_eq!(sink.days_on_disk(), [18_999, 19_000]);
    assert_eq!(sink.count(|counts| &counts.deleted), 4);
}

/// The warnings say the latest change at one a minute: a stop goes out, a change back and a stop
/// again in the same minute leave only the stop, which goes out once the minute passes (review
/// LC10-P-011). Break: the first change that waits kept, and not the latest.
#[test]
fn warnings_keep_the_latest_change() {
    let sink = sink_at(|_| {}, Hooks::default(), 19_000, WIDE);
    sink.line("today");
    sink.limits(limits(3, 3650));
    assert!(sink.barrier());
    assert_eq!(sink.noticed(), [Notice::Stopped(Stop::Cap)]);
    sink.ms(10_000);
    sink.limits(WIDE);
    sink.line("a");
    assert!(sink.barrier());
    sink.ms(20_000);
    sink.limits(limits(3, 3650));
    sink.ms(59_999);
    assert!(sink.barrier());
    assert_eq!(sink.noticed(), [Notice::Stopped(Stop::Cap)]);
    sink.ms(60_000);
    assert!(sink.barrier());
    assert_eq!(
        sink.noticed(),
        [Notice::Stopped(Stop::Cap), Notice::Stopped(Stop::Cap)]
    );
    assert_eq!(sink.count(|counts| &counts.notices), 2);
}

/// Large and small lines in turn give no warnings that alternate: a line too large for the room
/// above the floor is dropped and counted apart, with its own warning once an hour, and leaves the
/// state of the stops as it is (decision 540). Breaks: a large line that stops the file; a warning
/// of a large line at each one.
#[test]
fn large_and_small_lines_give_no_alternating_warnings() {
    let hooks = Hooks::default();
    hooks.set_space(Ok(free(510)));
    let sink = sink_at(|_| {}, hooks, 19_000, WIDE);
    for _ in 0..3 {
        sink.line(&of_size(50));
        sink.line(&of_size(5));
    }
    assert!(!sink.barrier());
    assert_eq!(sink.noticed(), [Notice::TooLarge]);
    assert_eq!(sink.count(|counts| &counts.too_large), 3);
    assert_eq!(sink.count(|counts| &counts.full), 0);
    assert_eq!(sink.count(|counts| &counts.written), 3);
    sink.ms(60_000);
    assert!(sink.barrier());
    assert_eq!(sink.noticed(), [Notice::TooLarge], "no change to say");
    sink.ms(3_599_999);
    sink.line(&of_size(50));
    assert!(!sink.barrier());
    assert_eq!(sink.noticed(), [Notice::TooLarge]);
    sink.ms(3_600_000);
    sink.line(&of_size(50));
    assert!(!sink.barrier());
    assert_eq!(sink.noticed(), [Notice::TooLarge, Notice::TooLarge]);
    assert_eq!(sink.read(19_000), format!("{0}\n{0}\n{0}\n", of_size(5)));
}

/// The warnings of the inventory keep the common limit and are counted: two failed scans at the
/// start, entries left out, and new limits whose scans fail again give one warning each, at a
/// fixed clock, and the real events of the log match the count (reviews LC10-003, LC10-A-007).
/// Break: an inventory that warns of its own.
#[test]
fn inventory_warnings_keep_the_limit() {
    let elsewhere = tempfile::tempdir().unwrap();
    let target = elsewhere.path().join("target");
    std::fs::write(&target, "target\n").unwrap();
    let hooks = Hooks::default();
    hooks.scans.lock().unwrap().extend([Some(1), Some(2)]);
    let sink = sink_at(
        move |root| {
            old(root, 18_999, 10);
            for days in 1..=3 {
                std::os::unix::fs::symlink(&target, root.join("logs").join(named(days))).unwrap();
            }
        },
        hooks,
        19_000,
        WIDE,
    );
    sink.line("out");
    assert!(!sink.barrier());
    assert_eq!(sink.noticed(), [Notice::Stopped(Stop::Sizes)]);
    sink.limits(WIDE);
    sink.line("in");
    assert!(sink.barrier());
    assert_eq!(
        sink.noticed(),
        [Notice::Stopped(Stop::Sizes), Notice::Excluded]
    );
    assert!(sink.trace().contains("entries=3"), "{}", sink.trace());
    sink.hooks
        .scans
        .lock()
        .unwrap()
        .extend([Some(1), Some(1), Some(1)]);
    for _ in 0..3 {
        sink.limits(WIDE);
    }
    assert!(sink.barrier());
    assert_eq!(sink.warns(), 2);
    assert_eq!(sink.count(|counts| &counts.notices), 2);
    sink.ms(60_000);
    assert!(sink.barrier());
    assert_eq!(
        sink.noticed(),
        [
            Notice::Stopped(Stop::Sizes),
            Notice::Excluded,
            Notice::Stopped(Stop::Sizes)
        ]
    );
    assert_eq!(sink.warns(), 3);
    assert_eq!(sink.count(|counts| &counts.notices), 3);
}

/// A failed prune has a warning of its own, which does not take the place of a change of state
/// that waits for its minute, and names the file and the error (reviews LC10-A-004,
/// LC10-A-005). Break: a failed prune in the slot of the stops.
#[test]
fn a_failed_prune_does_not_hide_a_change_of_state() {
    let sink = sink_at(|root| old(root, 18_990, 10), Hooks::default(), 19_000, WIDE);
    sink.line("today");
    sink.limits(limits(3, 3650));
    assert!(sink.barrier());
    sink.ms(10_000);
    sink.limits(WIDE);
    sink.line("again");
    assert!(sink.barrier());
    *sink.hooks.unlink_fails.lock().unwrap() = Some(Errno::ACCESS);
    sink.limits(limits(1 << 30, 1));
    assert!(sink.barrier());
    assert_eq!(
        sink.noticed(),
        [Notice::Stopped(Stop::Cap), Notice::PruneFailed]
    );
    let trace = sink.trace();
    assert!(
        trace.contains(&named(18_990)) && trace.contains("Permission denied"),
        "{trace}"
    );
    sink.ms(60_000);
    assert!(sink.barrier());
    assert_eq!(
        sink.noticed(),
        [
            Notice::Stopped(Stop::Cap),
            Notice::PruneFailed,
            Notice::Writing
        ]
    );
}

/// The floor comes before the cap: a line that the floor drops, under the floor or too large for
/// the room above it, deletes no file (review LC10-A-008). Break: the cap before the floor.
#[test]
fn the_floor_comes_before_the_cap() {
    let hooks = Hooks::default();
    hooks.set_space(Ok(free(100)));
    let sink = sink_at(
        |root| old(root, 18_999, 100),
        hooks,
        19_000,
        limits(150, 3650),
    );
    sink.line(&of_size(60));
    assert!(!sink.barrier());
    sink.hooks.set_space(Ok(free(510)));
    sink.ms(60_000);
    sink.line(&of_size(60));
    assert!(!sink.barrier());
    assert!(sink.exists(18_999));
    assert_eq!(sink.count(|counts| &counts.deleted), 0);
    assert_eq!(sink.count(|counts| &counts.full), 1);
    assert_eq!(sink.count(|counts| &counts.too_large), 1);
}

/// A warning that waits goes out once its minute passes, with no further item: the worker wakes
/// for it (review LC10-A-010). The test moves the clock only once the worker finished the last
/// item and its flush and is about to wait, so only a timed wake can send the warning (review
/// LC10-F-001). Break: a worker that waits for the next item alone.
#[test]
fn a_waiting_warning_goes_out_in_a_quiet_log() {
    let hooks = Hooks::default();
    let (idle, idled) = mpsc::channel();
    *hooks.idle.lock().unwrap() = Some(idle);
    let sink = sink_at(|_| {}, hooks, 19_000, WIDE);
    sink.line("today");
    sink.limits(limits(3, 3650));
    assert!(sink.barrier());
    // The change back waits 10 ms of the test clock.
    sink.ms(59_990);
    sink.limits(WIDE);
    sink.line("again");
    assert!(sink.barrier());
    // Six items: wait until the worker took them all and is about to wait for a seventh.
    let deadline = Instant::now() + BOUND;
    while idled
        .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        .expect("the worker waits for an item")
        < 6
    {}
    assert_eq!(sink.noticed(), [Notice::Stopped(Stop::Cap)]);
    sink.ms(60_000);
    while sink.noticed().len() < 2 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(
        sink.noticed(),
        [Notice::Stopped(Stop::Cap), Notice::Writing]
    );
}

/// A new day ends a pause of the floor (review LC10-A-010). Break: a pause that a new day keeps.
#[test]
fn a_new_day_ends_a_pause_of_the_floor() {
    let hooks = Hooks::default();
    hooks.set_space(Ok(free(100)));
    let sink = sink_at(|_| {}, hooks, 19_000, WIDE);
    sink.line("under");
    assert!(!sink.barrier());
    sink.hooks.set_space(Ok(PLENTY));
    sink.day(19_001);
    sink.line("next day");
    assert!(sink.barrier());
    assert_eq!(sink.read(19_001), "next day\n");
}

/// A cap deletion that fails, followed by a rescan that fails too: the stop of the deletion still
/// names the file and the error of the deletion when it goes out (review LC10-F-002). Break: the
/// details of the deletion set before the rescan.
#[test]
fn a_failed_rescan_keeps_the_details_of_the_deletion() {
    let hooks = Hooks::default();
    *hooks.unlink_fails.lock().unwrap() = Some(Errno::ACCESS);
    hooks.scans.lock().unwrap().extend([None, None, Some(1)]);
    let sink = sink_at(
        |root| old(root, 18_999, 100),
        hooks,
        19_000,
        limits(120, 3650),
    );
    sink.line(&of_size(30));
    assert!(!sink.barrier());
    assert_eq!(sink.noticed(), [Notice::Stopped(Stop::Sizes)]);
    sink.ms(60_000);
    assert!(sink.barrier());
    assert_eq!(
        sink.noticed(),
        [Notice::Stopped(Stop::Sizes), Notice::Stopped(Stop::Delete)]
    );
    let trace = sink.trace();
    let last = trace.lines().rfind(|line| line.contains(" WARN ")).unwrap();
    assert!(
        last.contains(&named(18_999)) && last.contains("Permission denied"),
        "{last}"
    );
}

/// With the files on the day of a zone (`log_local_time`), the prune keeps the file of the day in
/// UTC too, while that day still runs: files of an earlier run on day 100, the clock of the files
/// at day 101 and UTC at day 100, with 1 day to keep. The file of day 100 stays through the next
/// local day and goes once UTC has left it (review LT-A-003). Break: a prune that keeps the day of
/// the clock alone.
#[test]
fn the_prune_keeps_the_file_of_the_utc_day() {
    let sink = sink_at(
        |root| old(root, 100, 10),
        Hooks::default(),
        101,
        limits(1 << 30, 1),
    );
    sink.utc_day(100);
    sink.line("first");
    assert!(sink.barrier());
    assert_eq!(sink.days_on_disk(), [100, 101]);
    sink.day(102);
    sink.line("second");
    assert!(sink.barrier());
    assert_eq!(sink.days_on_disk(), [100, 101, 102], "UTC is still on 100");
    sink.day(103);
    sink.utc_day(103);
    sink.line("third");
    assert!(sink.barrier());
    assert!(!sink.exists(100), "UTC left day 100");
    assert_eq!(sink.days_on_disk(), [101, 102, 103]);
}

/// The cap does not delete the file of the day in UTC to make room for the day of the zone: the
/// files of days 99 and 101 under a cap of 100 octets, the clock of the files at day 100 and UTC at
/// day 101. A line that cannot fit beside the file of 101 is lost, and no file goes (review
/// LT-A-003). Break: a cap that keeps the day of the clock alone, and the file of day 101, the
/// newest, is deleted.
#[test]
fn the_cap_keeps_the_file_of_the_utc_day() {
    let sink = sink_at(
        |root| {
            old(root, 99, 30);
            old(root, 101, 80);
        },
        Hooks::default(),
        100,
        limits(100, 3650),
    );
    sink.utc_day(101);
    sink.line(&"y".repeat(30));
    assert!(!sink.barrier(), "the line does not fit");
    assert!(sink.exists(101), "the newest file stays");
    assert!(sink.exists(99), "no deletion would make room");
    assert_eq!(sink.count(|counts| &counts.deleted), 0);
}
