//! The paths of production code that cross the test hooks of `zone-store`, in a build of the crate with
//! neither `cfg(test)` nor debug assertions, where each hook is its fallback. CI runs it as
//! `cargo test --release -p zone-store --test release_paths`: a test of the crate itself builds it with
//! `cfg(test)` and runs the real hooks. Each test takes an ordinary path through one module
//! `hooks` and checks the ordinary result, so a fallback that turns a fault on fails it.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dns_proto::{Class, Name, RData, Record, Serial, Ttl};
use zone::ZoneId;
use zone::journal::{Added, Addition, Header, Kind, Transaction};
use zone_store::journal::rewrite::{Copy, Renamed, Served, check_renamed};
use zone_store::journal::{Journal, history_start, history_step, new_id};

fn zone() -> ZoneId {
    ZoneId::new("example-test").unwrap()
}

fn transaction(sequence: u64) -> Transaction {
    let name = Name::from_text("laptop.example.test").unwrap();
    let record = Record::new(
        name,
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::A([192, 0, 2, 5].into()),
    );
    Transaction {
        kind: Kind::Change,
        sequence,
        serial_before: Serial::new(1),
        serial_after: Serial::new(2),
        time: 1_791_374_400,
        command: [5; 16],
        removed: Vec::new(),
        added: vec![Added {
            record,
            refreshed: None,
            how: Addition::New,
        }],
        noted: Vec::new(),
    }
}

/// A new journal, its appends and a prune of it cross the hooks of `zone_store::journal`: the
/// fault of a new journal, of an append, of a tear and of a sync, the faults of each step of the
/// file side of a prune, and the points of a copy, a delta, a check and a rename. With each
/// fallback, the journal takes each append, and the prune puts the copy in its place.
/// Break: a fallback `new_journal_fails`, `append_fails`, `append_tears` or `sync_fails` that says
/// yes, or a fallback `failure` that gives an error, fails the test.
#[test]
fn a_journal_and_its_prune_go_through_every_fallback_of_the_journal() {
    let dir = tempfile::tempdir().unwrap();
    let zones = dir.path().join("zones");
    let header = Header {
        zone: zone(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    Journal::write_new(&zones, &header).unwrap();
    let mut journal = Journal::place(&zones, &zone()).unwrap();
    let mut history = history_start(&header);
    for sequence in 1..=6 {
        let checksum = journal.append(&transaction(sequence)).unwrap();
        history = history_step(history, sequence, &checksum);
    }
    let served = Served {
        sequence: 6,
        history,
    };
    let mut copy = Copy::make(&zones, &zone(), header.id.octets(), 3, served).unwrap();
    journal.append(&transaction(7)).unwrap();
    let delta = copy.delta().unwrap();
    copy.append(&delta).unwrap();
    let checked = copy.check(|| {}).unwrap();
    let pruned = copy.header().clone();
    assert!(matches!(copy.rename(&zones).unwrap(), Renamed::Committed));
    check_renamed(&zones, &zone(), &pruned, checked).unwrap();
    drop(journal);
    let (opened, outline) = Journal::open(&zones, &zone()).unwrap();
    assert_eq!(opened.sequence(), 7);
    assert_eq!(outline.header.base, 3);
}

/// The check of a copy of a secondary zone, a move aside of the copy and the deletes of a restore
/// cross the hooks of `zone_store::secondary_copies` and of its places: the write, the rename and
/// the sync of a directory, the open beneath, the points of a look and of an open, each step of
/// the move aside, and each point of a delete of a restore. With each fallback, the check is
/// written, the copy goes aside, and the restore deletes the files of the zone.
/// Break: a fallback `aside_step` or `restore_fault` that fails, or a fallback `write`, `rename`
/// or `sync` of the place that fails, fails the test.
#[test]
fn a_copy_of_a_secondary_goes_aside_and_a_restore_deletes_it_through_every_fallback() {
    use std::os::fd::AsFd as _;

    use zone_store::secondary_copies::{
        Checked, checked_path, damaged_path, path, remove_for_restore, set_aside, write_checked,
    };

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("state");
    std::fs::create_dir_all(&root).unwrap();
    let id = zone();
    let at = UNIX_EPOCH + Duration::from_secs(1_791_374_400);
    let checked = Checked::new(
        Serial::new(7),
        at,
        at + Duration::from_secs(3_600),
        "192.0.2.1:53".parse().unwrap(),
    );
    write_checked(&root, &id, &checked).unwrap();
    assert!(checked_path(&root, &id).exists());
    std::fs::write(path(&root, &id), b"a copy that does not read").unwrap();
    assert!(set_aside(&root, &id).unwrap(), "the copy went aside");
    assert!(damaged_path(&root, &id).exists());
    assert!(!path(&root, &id).exists());
    assert!(!checked_path(&root, &id).exists());

    write_checked(&root, &id, &checked).unwrap();
    std::fs::write(path(&root, &id), b"a copy").unwrap();
    let handle = std::fs::File::open(&root).unwrap();
    let gone = remove_for_restore(handle.as_fd(), &root).unwrap();
    assert!(
        !gone.is_empty(),
        "the restore deleted the files of the zone"
    );
    assert!(!path(&root, &id).exists());
    assert!(!checked_path(&root, &id).exists());
}

/// A start, a tick, a stop and a resume of the zone clock cross the hooks of
/// `zone_store::zone_clock`: the faults of each step of a write, by thread and by state root, the
/// stop of a crash after a step, the state of the last good write, and the wait before the lock of
/// a resume. With each fallback, each write of the clock takes.
/// Break: a fallback `io`, `by_root` or `after` of the clock file that fails fails the test.
#[test]
fn the_zone_clock_writes_through_every_fallback_of_the_clock() {
    use tadoru_core::Clock;
    use zone_store::zone_clock::{
        ClockFile, FILE, Reading, Reliance, Sample, SharedClock, ZoneClock, read,
    };

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let wall = UNIX_EPOCH + Duration::from_secs(1_791_374_400);
    let at = |hours: u64| {
        Reading::new(
            wall + Duration::from_secs(hours * 3_600),
            Duration::from_secs(100 + hours * 3_600),
        )
    };
    let (mut clock, started) = ZoneClock::start(root, at(0), Reliance::Nothing);
    assert!(started.unwritten.is_none(), "the running mark is written");
    clock.tick(at(2), Clock::Synchronized);
    assert_eq!(clock.last_failed(), None);
    clock.stop(at(3)).unwrap();
    assert!(matches!(read(root), ClockFile::Read(_)), "{:?}", read(root));
    assert!(root.join(FILE).exists());

    let (clock, started) = ZoneClock::start(root, at(4), Reliance::Nothing);
    assert!(started.unwritten.is_none());
    let reading = at(5);
    let shared = SharedClock::new(
        clock,
        move || Sample::from(reading),
        |_: SystemTime| Clock::Synchronized,
    );
    let _ = shared.resume();
    assert!(shared.stop().unwrap().is_ok());
}

/// The variable that tells a child of a test below its root, and the line that it prints once its
/// checks passed.
const CHILD_ROOT: &str = "TADORU_TEST_RELEASE_PATHS_ROOT";
const CHILD_DONE: &str = "the child checked the failed write";

/// Run the test `name` of this binary again in a child under `ulimit -f blocks`, with `SIGXFSZ`
/// ignored, so a write past the limit fails with `EFBIG` after a valid open, and hold that the
/// child passed its checks.
fn in_a_child_with_a_file_limit(name: &str, root: &std::path::Path, blocks: u64) {
    let output = std::process::Command::new("sh")
        .arg("-c")
        .arg(format!(
            "trap '' XFSZ; ulimit -f {blocks} && exec \"$0\" --exact \"$1\" --test-threads 1 \
             --nocapture"
        ))
        .arg(std::env::current_exe().unwrap())
        .arg(name)
        .env(CHILD_ROOT, root)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stdout}\n{stderr}");
    assert!(stdout.contains(CHILD_DONE), "{stdout}\n{stderr}");
}

/// An append of one transaction of many records that the limit of the size of a file cuts short
/// fails, and the journal goes back to its length before the append (`journal::hooks::
/// keeps_the_tail`). The parent makes the journal; the child appends under a limit just past its
/// end, which the group of the append passes.
/// Break: a fallback `keeps_the_tail` that says yes leaves the part of the group that the limit
/// let through.
#[test]
fn an_append_that_the_disk_cuts_short_leaves_the_journal_as_it_was() {
    let big = || {
        let mut many = transaction(2);
        many.added = (0..3_000_u32)
            .map(|at| Added {
                record: Record::new(
                    Name::from_text(&format!("host-{at}.example.test")).unwrap(),
                    Class::IN,
                    Ttl::new(300).unwrap(),
                    RData::A(at.to_be_bytes().into()),
                ),
                refreshed: None,
                how: Addition::New,
            })
            .collect();
        many
    };
    if let Some(root) = std::env::var_os(CHILD_ROOT) {
        let zones = std::path::PathBuf::from(root);
        let (mut journal, _) = Journal::open(&zones, &zone()).unwrap();
        let file = zones.join(zone().as_str()).join(zone_store::journal::FILE);
        let before = std::fs::metadata(&file).unwrap().len();
        let refused = journal.append(&big());
        assert!(refused.is_err(), "the append past the limit failed");
        assert_eq!(std::fs::metadata(&file).unwrap().len(), before);
        println!("{CHILD_DONE}");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let zones = dir.path().join("zones");
    let header = Header {
        zone: zone(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    Journal::write_new(&zones, &header).unwrap();
    let mut journal = Journal::place(&zones, &zone()).unwrap();
    journal.append(&transaction(1)).unwrap();
    drop(journal);
    let file = zones.join(zone().as_str()).join(zone_store::journal::FILE);
    let length = std::fs::metadata(&file).unwrap().len();
    // Past the end in blocks of 512 octets, as POSIX counts them, and well short of the end and
    // the group in blocks of 1024, as some shells count them.
    let blocks = length / 512 + 2;
    let mut group = Vec::new();
    big().write(&mut group).unwrap();
    assert!(
        (blocks * 1024) < length + u64::try_from(group.len()).unwrap(),
        "the group passes the limit"
    );
    in_a_child_with_a_file_limit(
        "an_append_that_the_disk_cuts_short_leaves_the_journal_as_it_was",
        &zones,
        blocks,
    );
    assert_eq!(std::fs::metadata(&file).unwrap().len(), length);
}

/// A start of the zone clock whose write the limit of the size of a file fails, at the staging of
/// `aging.clock.new`, says that the running mark is unwritten, and takes the new file away again
/// (`zone_clock::file::hooks::crashed`).
/// Break: a fallback `crashed` that says yes leaves `aging.clock.new`.
#[test]
fn a_start_of_the_clock_whose_write_fails_takes_its_new_file_away() {
    use zone_store::zone_clock::{NEW, Reading, Reliance, ZoneClock};

    if let Some(root) = std::env::var_os(CHILD_ROOT) {
        let root = std::path::PathBuf::from(root);
        let at = Reading::new(
            UNIX_EPOCH + Duration::from_secs(1_791_374_400),
            Duration::from_secs(100),
        );
        let (_clock, started) = ZoneClock::start(&root, at, Reliance::Nothing);
        assert!(started.unwritten.is_some(), "the write failed");
        assert!(!root.join(NEW).exists(), "the new file went");
        println!("{CHILD_DONE}");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    in_a_child_with_a_file_limit(
        "a_start_of_the_clock_whose_write_fails_takes_its_new_file_away",
        dir.path(),
        0,
    );
    assert!(!dir.path().join(NEW).exists());
}
