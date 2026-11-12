#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;

/// 2026-11-11T15:00:00Z.
const T: u64 = 1_794_409_200;
/// 2026-11-11T14:10:00Z.
const S: u64 = 1_794_406_200;

fn at(seconds: u64, nanos: u32) -> SystemTime {
    UNIX_EPOCH + Duration::new(seconds, nanos)
}

const HELD: &str = "\
# The state of the zone clock of this node (ADR-156, ADR-334). The server writes this file.
version = 1
time = 2026-11-11T15:00:00Z
running = true
held = true

[hold]
since = 2026-11-11T14:10:00Z
steps = 600
ends = \"quiet\"
";

const RUNS: &str = "\
# The state of the zone clock of this node (ADR-156, ADR-334). The server writes this file.
version = 1
time = 2026-11-11T15:00:00Z
running = false
held = false
";

fn read_text(text: &str) -> ClockFile {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(FILE), text).unwrap();
    read(dir.path())
}

fn on_disk(dir: &Path, name: &str) -> Option<String> {
    std::fs::read_to_string(dir.join(name)).ok()
}

/// The text is exact, the times round down to a second and the steps round up, so the file never
/// says that the clock knows a later time or fewer steps than it does.
#[test]
fn the_file_of_version_1_writes_its_literal_text() {
    let hold = Hold::new(at(S, 999_999_999), Duration::new(599, 1), HoldEnd::Quiet);
    let stored = Stored::new(at(T, 700_000_000), true, Some(hold));
    assert_eq!(stored.to_text(), HELD);
    assert_eq!(stored.time(), at(T, 0));
    assert_eq!(stored.hold().unwrap().since(), at(S, 0));
    assert_eq!(stored.hold().unwrap().steps(), Duration::from_secs(600));
    assert_eq!(Stored::new(at(T, 0), false, None).to_text(), RUNS);
    let resume = Stored::new(
        at(T, 0),
        true,
        Some(Hold::new(at(S, 0), Duration::ZERO, HoldEnd::Resume)),
    );
    assert!(
        resume.to_text().ends_with("steps = 0\nends = \"resume\"\n"),
        "{}",
        resume.to_text()
    );
}

/// A time outside the range of the file writes as the nearer end, and reads again.
#[test]
fn a_time_outside_the_range_writes_as_its_end() {
    let early = Stored::new(UNIX_EPOCH - Duration::from_secs(5), true, None);
    assert!(early.to_text().contains("time = 1970-01-01T00:00:00Z\n"));
    let late = Stored::new(
        UNIX_EPOCH + Duration::from_secs(400_000_000_000),
        true,
        None,
    );
    assert!(late.to_text().contains("time = 9999-12-31T23:59:59Z\n"));
    assert_eq!(read_text(&late.to_text()), ClockFile::Read(late));
}

/// The two literal files read as their states, and a write reads back as it was written.
#[test]
fn the_file_of_version_1_reads_as_written() {
    let held = Stored::new(
        at(T, 0),
        true,
        Some(Hold::new(
            at(S, 0),
            Duration::from_secs(600),
            HoldEnd::Quiet,
        )),
    );
    assert_eq!(read_text(HELD), ClockFile::Read(held));
    assert_eq!(
        read_text(RUNS),
        ClockFile::Read(Stored::new(at(T, 0), false, None))
    );

    let dir = tempfile::tempdir().unwrap();
    let resume = Stored::new(
        at(T, 5),
        false,
        Some(Hold::new(at(S, 9), Duration::new(3, 1), HoldEnd::Resume)),
    );
    write(dir.path(), &resume).unwrap();
    assert_eq!(read(dir.path()), ClockFile::Read(resume));
    assert_eq!(
        read(tempfile::tempdir().unwrap().path()),
        ClockFile::Missing
    );
}

/// Each form that is not version 1 is refused with its reason, and a later version is named as
/// one.
#[test]
fn a_file_that_is_not_version_1_is_refused() {
    let damaged = |text: &str| match read_text(text) {
        ClockFile::Unread(ClockUnread::Damaged(why)) => why,
        other => panic!("{text:?} gave {other:?}"),
    };
    assert_eq!(
        read_text(&HELD.replace("version = 1", "version = 2")),
        ClockFile::Unread(ClockUnread::Version(2))
    );
    assert_eq!(
        damaged(&HELD.replace("version = 1\n", "")),
        "it has no version"
    );
    assert_eq!(
        damaged(&HELD.replace("version = 1", "version = \"1\"")),
        "it has no version"
    );
    let keys = "a key is missing, unknown or of another type";
    assert_eq!(damaged(&format!("{RUNS}extra = 1\n")), keys);
    assert_eq!(
        damaged(&HELD.replace("ends = \"quiet\"\n", "ends = \"quiet\"\nmore = 1\n")),
        keys
    );
    assert_eq!(damaged(&RUNS.replace("running = false\n", "")), keys);
    assert_eq!(damaged(&RUNS.replace("held = false\n", "")), keys);
    let mismatch = "held does not match the table [hold]";
    assert_eq!(
        damaged(&HELD.replace("held = true", "held = false")),
        mismatch
    );
    assert_eq!(
        damaged(&RUNS.replace("held = false", "held = true")),
        mismatch
    );
    assert_eq!(damaged(&HELD.replace("steps = 600\n", "")), keys);
    assert_eq!(damaged(&HELD.replace("\"quiet\"", "\"later\"")), keys);
    assert_eq!(damaged(&RUNS.replace("false", "\"no\"")), keys);
    assert_eq!(
        damaged(&RUNS.replace("15:00:00Z", "15:00:00")),
        "a time does not read"
    );
    assert_eq!(
        damaged(&HELD.replace("since = 2026-11-11T14:10:00Z", "since = 2026-11-11")),
        "a time does not read"
    );
    assert_eq!(
        damaged(&HELD.replace("steps = 600", "steps = -1")),
        "the steps are negative"
    );
    assert_eq!(damaged("version = 1\ntime = ["), "it is not TOML");
    let mut not_text = RUNS.as_bytes().to_vec();
    not_text.push(0xff);
    assert_eq!(
        parse(&not_text),
        Err(ClockUnread::Damaged("it is not UTF-8"))
    );
    let long = format!("{RUNS}{}", "#".repeat(64 * 1024));
    assert_eq!(damaged(&long), "it is longer than 64 KiB");
    // A later version is named as one, whatever its size and its form (review ZC-A-004).
    let later = format!(
        "{}{}",
        RUNS.replace("version = 1", "version = 2"),
        "#".repeat(64 * 1024)
    );
    assert_eq!(
        read_text(&later),
        ClockFile::Unread(ClockUnread::Version(2))
    );
    let later = RUNS.replace("version = 1", "version = 2\nwhat = [");
    assert_eq!(
        read_text(&later),
        ClockFile::Unread(ClockUnread::Version(2))
    );
    let longest = format!("{RUNS}#{}", " ".repeat(64 * 1024 - RUNS.len() - 1));
    assert_eq!(longest.len(), 64 * 1024);
    assert_eq!(
        read_text(&longest),
        ClockFile::Read(Stored::new(at(T, 0), false, None))
    );
}

/// A file cut at any byte reads as a state or is refused, and never panics. A held file, of a
/// running server or of a stop, never reads as a clock that is not held: `held` names the hold
/// before its table comes (review ZC-A-002).
#[test]
fn every_prefix_of_a_file_reads_or_is_refused() {
    let stopped = HELD.replace("running = true", "running = false");
    for file in [HELD, stopped.as_str(), RUNS] {
        let mut read = 0;
        for end in 0..=file.len() {
            if let Ok(stored) = parse(&file.as_bytes()[..end]) {
                read += 1;
                assert_eq!(stored.hold().is_some(), file.contains("[hold]"), "{end}");
                assert!(end >= file.len() - 1, "only the whole file reads: {end}");
            }
        }
        assert_eq!(
            read, 2,
            "the whole file reads, with and without its last newline"
        );
    }
}

/// A directory in the place of the file is a failed read, not damage and not a missing file.
#[test]
fn a_read_that_the_system_refuses_is_named_as_such() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join(FILE)).unwrap();
    assert!(
        matches!(read(dir.path()), ClockFile::Unread(ClockUnread::Io(_))),
        "{:?}",
        read(dir.path())
    );
}

/// A write leaves no `.new`, replaces one that a crash left, and gives the file the mode 0644.
#[test]
fn a_write_replaces_the_file_and_a_stale_new() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(NEW), "version = 1\ntime = 20").unwrap();
    write(dir.path(), &Stored::new(at(T, 0), false, None)).unwrap();
    assert_eq!(on_disk(dir.path(), FILE).as_deref(), Some(RUNS));
    assert_eq!(on_disk(dir.path(), NEW), None);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.path().join(FILE))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o644);
    }
}

/// A failure before the rename leaves the old file and no `.new`. A failure of the sync of the
/// directory comes after the rename, so the new file is in place and the write still fails.
#[test]
fn a_failed_step_of_a_write_leaves_the_files_by_its_step() {
    let old = Stored::new(at(T, 0), false, None);
    let new = Stored::new(at(T + 60, 0), true, None);
    for (step, file) in [
        (WriteStep::Write, RUNS.to_owned()),
        (WriteStep::Sync, RUNS.to_owned()),
        (WriteStep::Rename, RUNS.to_owned()),
        (WriteStep::SyncDirectory, new.to_text()),
    ] {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), &old).unwrap();
        hook::fail(&[step]);
        write(dir.path(), &new).expect_err("the step fails");
        assert_eq!(hook::fails_left(), 0, "{step:?}");
        assert_eq!(on_disk(dir.path(), FILE), Some(file), "{step:?}");
        assert_eq!(on_disk(dir.path(), NEW), None, "{step:?}");
        write(dir.path(), &new).expect("the hook fails one write");
    }
}

/// A crash leaves the disk as its step left it: a whole `.new` beside the old file before the
/// rename, and the new file after it.
#[test]
fn a_crash_leaves_the_files_by_its_step() {
    let old = Stored::new(at(T, 0), false, None);
    let new = Stored::new(at(T + 60, 0), true, None);
    for (step, file, left) in [
        (WriteStep::Write, RUNS.to_owned(), Some(new.to_text())),
        (WriteStep::Sync, RUNS.to_owned(), Some(new.to_text())),
        (WriteStep::Rename, new.to_text(), None),
        (WriteStep::SyncDirectory, new.to_text(), None),
    ] {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), &old).unwrap();
        hook::crash_after(step);
        write(dir.path(), &new).expect_err("the process stops");
        write(dir.path(), &old).expect_err("a dead process writes nothing");
        hook::revive();
        assert_eq!(on_disk(dir.path(), FILE), Some(file), "{step:?}");
        assert_eq!(on_disk(dir.path(), NEW), left, "{step:?}");
    }
}

/// The file is 0644 whatever the umask is. The check runs in a child process under umask 077,
/// where the open alone gives 0600, so it holds the mode that the handle sets (review ZC-A-003).
/// The child writes a mark, so a child that ran no test fails the parent.
#[cfg(unix)]
#[test]
fn the_file_has_its_mode_under_any_umask() {
    use std::os::unix::fs::PermissionsExt;
    if let Some(mark) = std::env::var_os("TADORU_ZONE_CLOCK_MODE_MARK") {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), &Stored::new(at(T, 0), false, None)).unwrap();
        let mode = std::fs::metadata(dir.path().join(FILE))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o644);
        std::fs::write(mark, "ran\n").unwrap();
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let mark = dir.path().join("mark");
    let status = std::process::Command::new("sh")
        .arg("-c")
        .arg("umask 077 && exec \"$0\" --exact \"$1\" --test-threads 1 --quiet")
        .arg(std::env::current_exe().unwrap())
        .arg("zone_clock::file::tests::the_file_has_its_mode_under_any_umask")
        .env("TADORU_ZONE_CLOCK_MODE_MARK", &mark)
        .status()
        .unwrap();
    assert!(status.success(), "the child said {status}");
    assert!(mark.exists(), "the child ran no test");
}

/// A failed sync of the directory says that the file is written, so the operator knows that the
/// mount refuses the sync and not the write (review ZC-A-008).
#[test]
fn a_failed_sync_of_the_directory_says_so() {
    let dir = tempfile::tempdir().unwrap();
    hook::fail(&[WriteStep::SyncDirectory]);
    let error = write(dir.path(), &Stored::new(at(T, 0), false, None)).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("aging.clock is written, and the directory could not be synced"),
        "{error}"
    );
}

/// The restore of `state` refuses the file of the zone clock under its own copy of the name, since
/// `state` cannot depend on `config` (decision 517).
#[test]
fn the_restore_knows_the_name_of_the_file() {
    assert_eq!(state::backup::ZONE_CLOCK_FILE, FILE);
}
