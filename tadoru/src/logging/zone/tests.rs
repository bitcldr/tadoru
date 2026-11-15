//! The tests of the zone of the log lines (task 12 of `11-console-parity/04-logs-and-stats.md`).
//!
//! The process cannot set `TZ` for itself, because the edition of the crate makes
//! `std::env::set_var` unsafe and `unsafe_code` is denied. So each test that needs a zone runs in
//! a child process that the parent starts with `TZ` set. The children are `#[ignore]`d tests of
//! this file that print a marker after their assertions, because the harness exits with success
//! where `--exact` matches no test.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::*;
use crate::logging::file::Day;
use config::{LogFormat, LogLevel};

/// A writer that keeps what the log writes.
#[derive(Clone, Default)]
struct Kept(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Kept {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Kept {
    fn lines(&self) -> Vec<String> {
        String::from_utf8(self.0.lock().unwrap().clone())
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect()
    }
}

/// The log in `format`, writing to a buffer.
fn log_in(
    format: LogFormat,
) -> (
    Box<dyn tracing::Subscriber + Send + Sync>,
    crate::logging::Log,
    Kept,
) {
    crate::logging::registered_beside();
    let kept = Kept::default();
    let sink = kept.clone();
    let (subscriber, log) =
        crate::logging::build_from(None, None, (LogLevel::Info, format), move || sink.clone());
    (subscriber, log, kept)
}

/// A node with `log_local_time` as given.
fn node(local: bool) -> config::Node {
    let raw: config::raw::Node = toml::from_str(&format!("log_local_time = {local}\n")).unwrap();
    config::Node::validate(raw, std::path::Path::new("node.toml")).unwrap()
}

/// The moment that a stamp names, in seconds and microseconds since the epoch, read back from its
/// text with its offset, or `None` where the text is not a stamp of this timer.
fn moment_of(stamp: &str) -> Option<(i64, u32)> {
    let number = |range: std::ops::Range<usize>| stamp.get(range)?.parse::<i64>().ok();
    let days = tadoru_core::retry::days_from_civil(number(0..4)?, number(5..7)?, number(8..10)?)?;
    let local = days * 86_400 + number(11..13)? * 3600 + number(14..16)? * 60 + number(17..19)?;
    let micros = u32::try_from(number(20..26)?).ok()?;
    let zone = stamp.get(26..)?;
    let offset = match zone {
        "Z" => 0,
        _ => {
            let sign = match zone.get(..1)? {
                "+" => 1,
                "-" => -1,
                _ => return None,
            };
            let part = |range: std::ops::Range<usize>| zone.get(range)?.parse::<i64>().ok();
            let seconds = match zone.len() {
                6 => 0,
                9 => part(7..9)?,
                _ => return None,
            };
            sign * (part(1..3)? * 3600 + part(4..6)? * 60 + seconds)
        }
    };
    Some((local - offset, micros))
}

fn at(seconds: u64, micros: u32) -> SystemTime {
    UNIX_EPOCH + Duration::new(seconds, micros * 1000)
}

fn stamp(at: SystemTime, offset: Option<i32>) -> String {
    let mut text = String::new();
    write_stamp(&mut text, at, offset).unwrap();
    text
}

/// The timer writes the offset it is given, with a `Z` for none, and the date follows the offset.
/// Break: the offset not added to the seconds, or a `+` for a west offset.
#[test]
fn a_stamp_writes_the_offset_and_the_date_follows_it() {
    // 2026-11-06T17:02:03.123456Z
    let moment = at(1_793_984_523, 123_456);
    assert_eq!(stamp(moment, None), "2026-11-06T17:02:03.123456Z");
    assert_eq!(stamp(moment, Some(0)), "2026-11-06T17:02:03.123456+00:00");
    assert_eq!(
        stamp(moment, Some(3600)),
        "2026-11-06T18:02:03.123456+01:00"
    );
    assert_eq!(
        stamp(moment, Some(-(9 * 3600 + 1800))),
        "2026-11-06T07:32:03.123456-09:30"
    );
    // The date moves with the offset: 23:30 UTC is already the next day at +02:00.
    let late = at(1_794_007_860, 5);
    assert_eq!(stamp(late, None), "2026-11-06T23:31:00.000005Z");
    assert_eq!(
        stamp(late, Some(2 * 3600)),
        "2026-11-07T01:31:00.000005+02:00"
    );
    // The first moment of the epoch, and a moment before it.
    assert_eq!(stamp(UNIX_EPOCH, None), "1970-01-01T00:00:00.000000Z");
    assert_eq!(
        stamp(UNIX_EPOCH - Duration::from_secs(5), None),
        "1970-01-01T00:00:00.000000Z"
    );
}

/// Whatever the offset, the stamp names the moment that it was given: reading it back gives the
/// same seconds and microseconds, including offsets with seconds and dates over a year end.
/// Break: a minute and a second swapped in the offset.
#[test]
fn a_stamp_names_the_moment_it_was_given() {
    let mut state = 0x9E37_79B9_7F4A_7C15_u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for _ in 0..5000 {
        let seconds = next() % 4_000_000_000;
        let micros = u32::try_from(next() % 1_000_000).unwrap();
        let offset = i32::try_from(next() % 100_801).unwrap() - 50_400;
        let text = stamp(at(seconds, micros), Some(offset));
        assert_eq!(
            moment_of(&text),
            Some((i64::try_from(seconds).unwrap(), micros)),
            "{text} at offset {offset}"
        );
    }
    // An offset with seconds writes them, in the form that the reader of the test takes back.
    let odd = stamp(at(1_000_000_000, 0), Some(3600 + 25 * 60 + 7));
    assert!(odd.ends_with("+01:25:07"), "{odd}");
}

/// Both forms carry the offset that the zone holds, and `Z` where it holds none. The time of the
/// line is the time of the write, in the offset it names. Break: the JSON form left on the timer
/// of the library.
#[test]
fn each_form_writes_the_offset_of_the_zone() {
    for format in [LogFormat::Text, LogFormat::Json] {
        let (subscriber, log, kept) = log_in(format);
        let zone = log.zone();
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!("off");
            zone.set(Some(5 * 3600 + 1800));
            tracing::info!("east");
            zone.set(Some(-3 * 3600));
            tracing::info!("west");
            zone.set(None);
            tracing::info!("off again");
        });
        let stamps: Vec<String> = kept
            .lines()
            .iter()
            .map(|line| match format {
                LogFormat::Json => {
                    let value: serde_json::Value = serde_json::from_str(line).unwrap();
                    value["timestamp"].as_str().unwrap().to_owned()
                }
                LogFormat::Text => line.split(' ').next().unwrap().to_owned(),
            })
            .collect();
        assert_eq!(stamps.len(), 4, "{format:?}");
        let suffixes: Vec<&str> = stamps.iter().map(|stamp| &stamp[26..]).collect();
        assert_eq!(suffixes, ["Z", "+05:30", "-03:00", "Z"], "{format:?}");
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        for stamp in &stamps {
            let (seconds, _) = moment_of(stamp).expect(stamp);
            let seconds = u64::try_from(seconds).unwrap();
            assert!((now - 60..=now + 1).contains(&seconds), "{stamp}");
        }
    }
}

/// A revision turns the setting on and off: the lines then carry an offset and then a `Z`. The
/// zone of the machine is whatever it is, so the test holds only the form. The warning of a second
/// revision that keeps the setting on is held by the child of a missing zone file.
#[test]
fn a_revision_turns_the_local_time_on_and_off() {
    let (subscriber, log, kept) = log_in(LogFormat::Text);
    tracing::subscriber::with_default(subscriber, || {
        tracing::info!("before");
        log.apply(&node(true));
        tracing::info!("local");
        log.apply(&node(false));
        tracing::info!("after");
    });
    let lines = kept.lines();
    let stamp_of = |word: &str| -> String {
        let line = lines.iter().find(|line| line.ends_with(word)).expect(word);
        line.split(' ').next().unwrap().to_owned()
    };
    assert!(stamp_of("before").ends_with('Z'));
    let local = stamp_of("local");
    assert!(!local.ends_with('Z'), "{local}");
    assert!(moment_of(&local).is_some(), "{local}");
    assert!(stamp_of("after").ends_with('Z'));
}

/// The day of a file follows the offset: late in the evening of UTC is already the next day in
/// the east, and a day earlier in the west of an early morning. Break: the offset not added.
#[test]
fn the_day_of_a_file_follows_the_zone() {
    // 2026-11-06T23:30:00Z
    let moment = at(1_794_007_800, 0);
    let name = |offset| Day::in_zone(moment, offset).name().unwrap();
    assert_eq!(name(None), "tadoru-2026-11-06.log");
    assert_eq!(name(Some(0)), "tadoru-2026-11-06.log");
    assert_eq!(name(Some(3600)), "tadoru-2026-11-07.log");
    assert_eq!(name(Some(-3600 * 12)), "tadoru-2026-11-06.log");
    let early = moment - Duration::from_secs(23 * 3600);
    assert_eq!(
        Day::in_zone(early, None).name().unwrap(),
        "tadoru-2026-11-06.log"
    );
    assert_eq!(
        Day::in_zone(early, Some(-3600)).name().unwrap(),
        "tadoru-2026-11-05.log"
    );
}

/// What the finder takes for a zone, with the files of a temporary directory in place of the files
/// of the machine. Break: `TZ` empty counted as no zone, or a missing file counted as one.
#[test]
fn a_machine_has_a_zone_by_the_rules_of_the_library() {
    use std::ffi::OsStr;
    let dir = tempfile::tempdir().unwrap();
    let zoneinfo = dir.path().join("zoneinfo");
    std::fs::create_dir_all(zoneinfo.join("Europe")).unwrap();
    std::fs::write(zoneinfo.join("Europe/Berlin"), b"TZif2").unwrap();
    let there = dir.path().join("localtime");
    std::fs::write(&there, b"TZif2").unwrap();
    let missing = dir.path().join("nothing-here");
    let dirs = [zoneinfo.clone()];
    let has = |tz: Option<&str>, localtime: &Path| has_zone(tz.map(OsStr::new), localtime, &dirs);

    // No `TZ`: the file of the machine decides.
    assert!(has(None, &there));
    assert!(!has(None, &missing), "no TZ and no /etc/localtime");
    // A directory is no zone file, and a link to a file is one.
    assert!(!has(None, dir.path()));
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&there, &link).unwrap();
    assert!(has(None, &link));
    // `TZ` empty is UTC on purpose, with or without the file.
    assert!(has(Some(""), &missing));
    assert!(has(Some(":"), &missing));
    // A file by name, with and without the colon, and by an absolute path.
    assert!(has(Some("Europe/Berlin"), &missing));
    assert!(has(Some(":Europe/Berlin"), &missing));
    assert!(has(
        Some(zoneinfo.join("Europe/Berlin").to_str().unwrap()),
        &missing
    ));
    // A name that is no file: UTC and no zone.
    assert!(
        !has(Some("Nowhere/Missing"), &there),
        "a file that is not there"
    );
    assert!(!has(Some(":Nowhere/Missing"), &there));
    assert!(!has(Some("Nowhere"), &there));
    assert!(!has(Some("/nowhere/at/all"), &there));
    assert!(!has(Some("Europe"), &there), "a directory");
    // A rule of POSIX needs no file, with the colon it is a file name.
    assert!(has(Some("CET-1CEST,M3.5.0,M10.5.0/3"), &missing));
    assert!(has(Some("UTC0"), &missing));
    assert!(has(Some("EST5EDT"), &missing));
    assert!(has(Some("<+0330>-3:30"), &missing));
    // The library drops the colon and reads the rest the same way, so a rule still reads.
    assert!(has(Some(":UTC0"), &missing));
    assert!(has(Some(":CET-1CEST,M3.5.0,M10.5.0/3"), &missing));
    assert!(!has(Some("UT"), &missing), "a name with no offset");
    assert!(!has(Some("Nowhere/Missing2"), &missing));
}

/// A refresh keeps the setting off: a find that a revision overtook cannot turn the local time on.
/// Break: a `store` in place of the guarded update.
#[test]
fn a_refresh_never_turns_the_zone_on() {
    let zone = Zone::default();
    zone.refresh(SystemTime::now());
    assert_eq!(zone.offset(), None);
    zone.set(Some(7));
    zone.refresh(SystemTime::now());
    assert_ne!(zone.offset(), Some(7), "a refresh finds the offset again");
    zone.turn_off();
    assert_eq!(zone.offset(), None);
}

/// The thread `log-zone` finds the offset again by itself. It needs a zone that differs from the
/// one it starts with, so the cell is set to a wrong value and the thread must correct it. The
/// wait has a deadline.
#[test]
fn the_thread_finds_the_offset_again() {
    let zone = Zone::default();
    zone.set(Some(i32::MAX / 2));
    zone.start(Duration::from_millis(10));
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while zone.offset() == Some(i32::MAX / 2) {
        assert!(
            std::time::Instant::now() < deadline,
            "the thread did not find the offset"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(zone.offset().is_some());
}

/// What a child prints after its assertions.
const RAN: &str = "the child of the zone tests ran to its end";

/// Run the ignored test `name` of this file in a child process, with `TZ` as given or removed.
fn child(name: &str, tz: Option<&str>) {
    let mut command = std::process::Command::new(std::env::current_exe().unwrap());
    command
        .args([
            "--ignored",
            "--exact",
            &format!("logging::zone::tests::{name}"),
            "--nocapture",
            "--test-threads=1",
        ])
        .stdin(std::process::Stdio::null());
    match tz {
        Some(value) => command.env("TZ", value),
        None => command.env_remove("TZ"),
    };
    let mut child = command
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    // The wait has a deadline, so a child that hangs fails the test and releases the lock of the
    // suite, which the run holds (review LT-A-005). Its output is small, so the pipes never fill.
    let until = std::time::Instant::now() + CHILD_LIMIT;
    let ended = loop {
        if child.try_wait().unwrap().is_some() {
            break true;
        }
        if std::time::Instant::now() > until {
            let _ = child.kill();
            break false;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let output = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        ended && output.status.success() && stdout.contains(RAN),
        "ended {ended}: {stdout}{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// The longest that a child may run.
const CHILD_LIMIT: Duration = Duration::from_secs(120);

/// A rule of POSIX that needs no zone file: central Europe, which moves its clock on the last
/// Sunday of March at 01:00 UTC and of October at 01:00 UTC.
const CENTRAL_EUROPE: &str = "CET-1CEST,M3.5.0,M10.5.0/3";

/// 2027-01-01T12:00:00Z and 2027-07-01T12:00:00Z.
const WINTER: u64 = 1_798_804_800;
const SUMMER: u64 = 1_814_443_200;

/// The offset found from eight threads at once is the one of the zone at each moment, each time.
/// Break: a lookup that keeps its answer in a shared variable of the first moment.
#[test]
fn the_offset_is_found_from_several_threads() {
    child("the_child_that_finds_from_threads", Some(CENTRAL_EUROPE));
}

#[test]
#[ignore = "a child of the_offset_is_found_from_several_threads"]
fn the_child_that_finds_from_threads() {
    let threads: Vec<_> = (0..8)
        .map(|thread| {
            std::thread::spawn(move || {
                for round in 0..300 {
                    let (moment, want) = match (thread + round) % 2 {
                        0 => (WINTER, 3600),
                        _ => (SUMMER, 7200),
                    };
                    assert_eq!(
                        offset_at(at(moment, 0)),
                        Some(want),
                        "thread {thread} round {round}"
                    );
                }
            })
        })
        .collect();
    for thread in threads {
        thread.join().unwrap();
    }
    println!("{RAN}");
}

/// Across the change of the clock for summer, and back, each line names the right moment: the
/// offset at the second before the change, at the change and after it, written and read back.
/// Break: the offset found once for the whole day.
#[test]
fn a_change_of_the_clock_for_summer_names_the_right_moment() {
    child("the_child_that_crosses_the_change", Some(CENTRAL_EUROPE));
}

#[test]
#[ignore = "a child of a_change_of_the_clock_for_summer_names_the_right_moment"]
fn the_child_that_crosses_the_change() {
    // 2027-03-28T01:00:00Z and 2027-10-31T01:00:00Z.
    for (change, before, after) in [(1_806_195_600_u64, 3600, 7200), (1_824_944_400, 7200, 3600)] {
        for (moment, want) in [(change - 1, before), (change, after), (change + 1, after)] {
            let found = offset_at(at(moment, 0)).unwrap();
            assert_eq!(found, want, "at {moment}");
            let text = stamp(at(moment, 250_000), Some(found));
            assert_eq!(
                moment_of(&text),
                Some((i64::try_from(moment).unwrap(), 250_000)),
                "{text}"
            );
        }
    }
    // The zone follows the clock: the thread of the zone moves the offset to the summer one.
    let zone = Zone::default();
    zone.set(Some(3600));
    zone.refresh(at(SUMMER, 0));
    assert_eq!(zone.offset(), Some(7200));
    zone.refresh(at(WINTER, 0));
    assert_eq!(zone.offset(), Some(3600));
    println!("{RAN}");
}

/// A `TZ` that names a missing file gives UTC and one warning, for each revision that turns the
/// setting on. A second revision that keeps it on says nothing. Break: the warning at each
/// revision, or no warning.
#[test]
fn a_missing_zone_file_gives_utc_and_one_warning() {
    child("the_child_with_a_missing_zone", Some("Nowhere/Missing"));
}

/// The same with no `TZ`: the machine decides by `/etc/localtime`, and the lines carry UTC where it
/// is not there. The child can only check the branch that its own machine has: a machine with
/// `/etc/localtime` checks that there is no warning, and one without it checks the warning. The
/// other branch is held by the table of `has_zone`, which takes the path of the file as an
/// argument (review LT-A-008).
#[test]
fn no_tz_gives_what_etc_localtime_gives() {
    child("the_child_with_no_tz", None);
}

fn warnings_of(kept: &Kept) -> usize {
    kept.lines()
        .iter()
        .filter(|line| line.contains("no time zone that the server can read"))
        .count()
}

#[test]
#[ignore = "a child of a_missing_zone_file_gives_utc_and_one_warning"]
fn the_child_with_a_missing_zone() {
    assert!(!has_zone_now());
    assert_eq!(offset_at(SystemTime::now()), Some(0), "the library gives 0");
    let (subscriber, log, kept) = log_in(LogFormat::Text);
    tracing::subscriber::with_default(subscriber, || {
        log.apply(&node(true));
        tracing::info!("first");
        log.apply(&node(true));
        tracing::info!("second");
        log.apply(&node(false));
        log.apply(&node(true));
    });
    assert_eq!(warnings_of(&kept), 2, "{:?}", kept.lines());
    let lines = kept.lines();
    let first = lines.iter().find(|line| line.ends_with("first")).unwrap();
    assert!(
        first.split(' ').next().unwrap().ends_with("+00:00"),
        "{first}"
    );
    assert_eq!(log.zone().offset(), Some(0));
    // The warning does not name the value of `TZ`.
    assert!(
        lines.iter().all(|line| !line.contains("Nowhere")),
        "{lines:?}"
    );
    println!("{RAN}");
}

#[test]
#[ignore = "a child of no_tz_gives_what_etc_localtime_gives"]
fn the_child_with_no_tz() {
    let there = std::fs::metadata("/etc/localtime").is_ok_and(|found| found.is_file());
    assert_eq!(has_zone_now(), there);
    let (subscriber, log, kept) = log_in(LogFormat::Text);
    tracing::subscriber::with_default(subscriber, || log.apply(&node(true)));
    assert_eq!(
        warnings_of(&kept),
        usize::from(!there),
        "{:?}",
        kept.lines()
    );
    println!("{RAN}");
}

/// The places of the zone files: a `TZDIR` that is set replaces the usual places, and one that is
/// empty or unset leaves them (review LT-A-001). Break: `TZDIR` added to the usual places.
#[test]
fn tzdir_replaces_the_usual_places() {
    use std::ffi::OsString;
    let only = zoneinfo_dirs(Some(OsString::from("/srv/zones")));
    assert_eq!(only, [PathBuf::from("/srv/zones")]);
    for none in [None, Some(OsString::new())] {
        let usual = zoneinfo_dirs(none);
        assert!(
            usual.contains(&PathBuf::from("/usr/share/zoneinfo")),
            "{usual:?}"
        );
    }
}

/// A rule after a colon reads as it does without: the offset is the one of the rule, with no
/// warning, as the C library reads it (review LT-A-001). Break: a colon that makes the rule a file
/// name, and the offset 0 with a warning.
#[test]
fn a_rule_after_a_colon_gives_its_offset() {
    child(
        "the_child_with_a_colon_rule",
        Some(":CET-1CEST,M3.5.0,M10.5.0/3"),
    );
}

#[test]
#[ignore = "a child of a_rule_after_a_colon_gives_its_offset"]
fn the_child_with_a_colon_rule() {
    assert!(has_zone_now());
    assert_eq!(offset_at(at(SUMMER, 0)), Some(7200));
    assert_eq!(offset_at(at(WINTER, 0)), Some(3600));
    println!("{RAN}");
}

/// The octets of a zone file of the version 1 with one rule of 3600 seconds east, and no change.
fn zone_file_of_one_hour() -> Vec<u8> {
    let mut file = b"TZif".to_vec();
    file.push(0);
    file.extend([0; 15]);
    // isutcnt, isstdcnt, leapcnt, timecnt, typecnt, charcnt.
    for count in [0_u32, 0, 0, 0, 1, 4] {
        file.extend(count.to_be_bytes());
    }
    file.extend(3600_i32.to_be_bytes());
    file.extend([0, 0]);
    file.extend(b"CET\0");
    file
}

/// The library reads the zone once, so a file that goes away while the server runs changes nothing
/// until a restart: the next find still gives the offset of the file, and writes no warning
/// (review LT-A-002). Break: a refresh that asks `has_zone_now` and writes 0 where it says no.
#[test]
fn a_zone_file_that_goes_away_leaves_the_offset_alone() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("zone");
    std::fs::write(&file, zone_file_of_one_hour()).unwrap();
    child(
        "the_child_whose_zone_file_goes_away",
        Some(&format!(":{}", file.display())),
    );
}

#[test]
#[ignore = "a child of a_zone_file_that_goes_away_leaves_the_offset_alone"]
fn the_child_whose_zone_file_goes_away() {
    let tz = std::env::var("TZ").unwrap();
    let file = PathBuf::from(tz.strip_prefix(':').unwrap());
    let (subscriber, log, kept) = log_in(LogFormat::Text);
    tracing::subscriber::with_default(subscriber, || log.apply(&node(true)));
    assert_eq!(log.zone().offset(), Some(3600), "the file is read");
    assert_eq!(warnings_of(&kept), 0);
    std::fs::remove_file(&file).unwrap();
    assert!(!has_zone_now(), "the file is gone");
    log.zone().refresh(SystemTime::now());
    assert_eq!(
        log.zone().offset(),
        Some(3600),
        "the refresh keeps the offset"
    );
    println!("{RAN}");
}
