//! The tests of the files of a secondary: the stage and the install of a copy, the deadline of the
//! two files after each crash point of a load and a check, a copy that does not read and goes
//! aside, a stray temporary file, the places that are refused, a write that fails at each step, and
//! the deletions. The mark of a copy, and a copy of form 1 with none, are in `mark_tests`.

use std::path::Path;

use super::place::hooks::{FAIL, Fail, LOOKED};
use super::*;

fn id() -> ZoneId {
    ZoneId::new("corp").unwrap()
}

fn apex() -> Name<'static> {
    Name::from_text("corp.example").unwrap()
}

/// The mark of the copies of these tests, which hold no ZONEMD record.
const MARK: CopyMark = CopyMark::Absent;

fn from() -> SocketAddr {
    "10.0.0.53:53".parse().unwrap()
}

/// A time `seconds` past 2026-11-29T10:00:00Z.
fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_795_946_400 + seconds)
}

/// The copy of corp.example at `serial`, with one address that tells copies apart.
fn copy(serial: u32) -> Copy {
    let text = format!(
        "$TTL 300\n@ IN SOA ns admin {serial} 3600 600 604800 300\n@ IN NS ns\n\
         ns IN A 10.0.0.53\nwww IN A 192.0.2.{serial}\n"
    );
    let zone = zone::Zone::read(id(), apex(), &text).unwrap();
    Copy::whole(id(), apex(), zone.holds().cloned().collect()).unwrap()
}

/// The copy at `serial`, with the deadline `expires`, staged and installed.
fn load(root: &Path, serial: u32, expires: SystemTime) {
    stage(root, &id(), &copy(serial), from(), at(0), expires, MARK)
        .unwrap()
        .install()
        .unwrap();
}

fn check(root: &Path, serial: u32, expires: SystemTime) {
    write_checked(
        root,
        &id(),
        &Checked::new(Serial::new(serial), at(60), expires, from()),
    )
    .unwrap();
}

/// The serial and the deadline of the copy that a start reads, and whether a `secondary.checked`
/// counted for nothing.
fn started(root: &Path) -> Option<(u32, SystemTime, Option<String>)> {
    read(root, &id(), &apex(), Signer::Refused)
        .unwrap()
        .map(|stored| {
            (
                stored.copy().zone().soa().serial.value(),
                stored.deadline(),
                stored.unchecked().map(ToString::to_string),
            )
        })
}

/// The names in the directory of the zone.
fn names(root: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(root.join("zones").join("corp"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

/// The temporary files in the directory of the zone.
fn temporaries(root: &Path) -> Vec<String> {
    names(root)
        .into_iter()
        .filter(|name| name.ends_with(".tmp"))
        .collect()
}

/// A staged copy stands in its temporary file alone, named as the atomic writes of the server name
/// theirs, until its install puts it in place, in directories that the stage made.
#[test]
fn a_staged_copy_is_in_place_only_after_its_install() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let staged = stage(root, &id(), &copy(1), from(), at(0), at(600), MARK).unwrap();
    assert_eq!(started(root), None, "nothing in place yet");
    let temporary = staged.path();
    let name = temporary.file_name().unwrap().to_str().unwrap().to_owned();
    assert!(
        name.starts_with(&format!(".secondary.zone.{}.", std::process::id())) && stray(&name),
        "{name}"
    );
    assert_eq!(temporary.parent().unwrap(), root.join("zones").join("corp"));
    assert_eq!(temporaries(root), [name]);
    staged.install().unwrap();
    assert_eq!(started(root), Some((1, at(600), None)));
    assert_eq!(names(root), ["secondary.zone"]);
    assert_eq!(
        path(root, &id()),
        root.join("zones").join("corp").join("secondary.zone")
    );
    let text = std::fs::read_to_string(path(root, &id())).unwrap();
    assert!(
        text.starts_with(
            ";tadoru secondary copy, form 2\n;serial=1\n;from=10.0.0.53:53\n\
             ;transferred=2026-11-29T10:00:00Z\n;expires=2026-11-29T10:10:00Z\n;zonemd=absent\n"
        ),
        "{text}"
    );
}

/// A staged copy that is dropped before its install takes its temporary file with it, and the copy
/// that stood stays.
#[test]
fn a_dropped_stage_deletes_its_temporary_file() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    load(root, 1, at(600));
    drop(stage(root, &id(), &copy(2), from(), at(0), at(900), MARK).unwrap());
    assert_eq!(temporaries(root), Vec::<String>::new());
    assert_eq!(started(root), Some((1, at(600), None)));
}

/// The text of `secondary.checked`, octet for octet, which reads back.
#[test]
fn a_check_writes_its_file_and_reads_back() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let checked = Checked::new(
        Serial::new(2_026_112_901),
        at(3_600) + Duration::from_millis(400),
        at(608_400),
        "[2001:db8::53]:5300".parse().unwrap(),
    );
    write_checked(root, &id(), &checked).unwrap();
    let text = std::fs::read_to_string(checked_path(root, &id())).unwrap();
    assert_eq!(
        text,
        "form = 1\nserial = 2026112901\nchecked = 2026-11-29T11:00:00Z\n\
         expires = 2026-12-06T11:00:00Z\nfrom = \"[2001:db8::53]:5300\"\n"
    );
    let read_back = Checked::read(&checked_path(root, &id()), text.as_bytes()).unwrap();
    assert_eq!(read_back, checked);
    assert_eq!(read_back.checked(), at(3_600), "whole seconds");
    assert_eq!(temporaries(root), Vec::<String>::new());
}

/// The deadline of the two files after each crash point of a load and of a check, each from the
/// same start: a copy at serial 1 whose check set the deadline T1.
///
/// - A crash during the transfer of serial 2, before the rename: the temporary file stays, the
///   start deletes it, and the copy at serial 1 serves until T1.
/// - A crash after the rename, before `secondary.checked`: the copy at serial 2 serves until the
///   `expires` of its header, T2, and not T1 of the check of serial 1, which the install deleted.
/// - After `secondary.checked` of the load: T2.
/// - A check of serial 2 that worked, later: its own deadline T3, not that of the header.
/// - A crash of the write of a later check before its rename: T3 stays.
#[test]
fn the_deadline_follows_the_two_files_after_each_crash_point() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let (t1, t2, t3) = (at(1_000), at(2_000), at(3_000));
    load(root, 1, at(500));
    check(root, 1, t1);
    assert_eq!(started(root), Some((1, t1, None)), "the check gives T1");

    // A crash before the rename.
    std::mem::forget(stage(root, &id(), &copy(2), from(), at(0), t2, MARK).unwrap());
    let strays = temporaries(root);
    assert_eq!(strays.len(), 1);
    assert_eq!(started(root), Some((1, t1, None)));
    assert_eq!(remove_strays(root, &id()).unwrap(), strays);
    assert_eq!(temporaries(root), Vec::<String>::new());
    assert_eq!(remove_strays(root, &id()).unwrap(), Vec::<String>::new());
    assert_eq!(started(root), Some((1, t1, None)));

    // A crash after the rename, before the check of the load.
    load(root, 2, t2);
    assert_eq!(started(root), Some((2, t2, None)));
    assert!(
        !checked_path(root, &id()).exists(),
        "the install deleted it"
    );

    // The check of the load.
    check(root, 2, t2);
    assert_eq!(started(root), Some((2, t2, None)));

    // A check that worked later.
    check(root, 2, t3);
    assert_eq!(started(root), Some((2, t3, None)));

    // A crash of the write of a later check, before its rename.
    FAIL.with(|fail| *fail.borrow_mut() = Some(Fail::Rename));
    let failed = write_checked(
        root,
        &id(),
        &Checked::new(Serial::new(2), at(90), at(4_000), from()),
    );
    assert!(matches!(failed, Err(PlaceError::Io { .. })), "{failed:?}");
    assert_eq!(temporaries(root), Vec::<String>::new());
    assert_eq!(started(root), Some((2, t3, None)));
    // And a stray of a check that a crash left, which the start deletes.
    let stray_name = ".secondary.checked.1.0.tmp";
    std::fs::write(root.join("zones/corp").join(stray_name), "form = 1\n").unwrap();
    assert_eq!(remove_strays(root, &id()).unwrap(), [stray_name]);
    assert_eq!(started(root), Some((2, t3, None)));
}

/// A `secondary.checked` that does not read counts for nothing: the deadline is that of the
/// header, and the reason names the file. Each fault beside the control that reads.
#[test]
fn a_check_that_does_not_read_counts_for_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    load(root, 2, at(2_000));
    check(root, 2, at(3_000));
    assert_eq!(started(root), Some((2, at(3_000), None)), "the control");
    let good = std::fs::read_to_string(checked_path(root, &id())).unwrap();
    for (bad, setting) in [
        (good.replace("form = 1", "form = 2"), "form"),
        (good.replace("serial = 2", "serial = -2"), "serial"),
        (good.replace("serial = 2", "serial = 4294967296"), "serial"),
        (good.replace("T10:50:00Z", "T10:50:00"), "expires"),
        (good.replace("10.0.0.53:53", "10.0.0.53"), "from"),
        (format!("{good}more = 1\n"), "secondary.checked"),
        (good.replace("from = ", "form = "), "secondary.checked"),
        (String::from("\u{0}\u{ff}"), "secondary.checked"),
    ] {
        std::fs::write(checked_path(root, &id()), &bad).unwrap();
        let stored = read(root, &id(), &apex(), Signer::Refused)
            .unwrap()
            .unwrap();
        assert_eq!(stored.deadline(), at(2_000), "{bad}");
        match stored.unchecked() {
            Some(Unchecked::Invalid(error)) => {
                assert_eq!(error.setting.as_deref(), Some(setting), "{bad}: {error}");
                assert_eq!(error.file, checked_path(root, &id()));
            }
            other => panic!("{bad}: {other:?}"),
        }
    }
    std::fs::write(checked_path(root, &id()), vec![b'#'; 64 * 1024 + 1]).unwrap();
    let stored = read(root, &id(), &apex(), Signer::Refused)
        .unwrap()
        .unwrap();
    assert!(matches!(
        stored.unchecked(),
        Some(Unchecked::Place(PlaceError::TooLarge {
            length: 65_537,
            ..
        }))
    ));
    assert_eq!(stored.deadline(), at(2_000));
}

/// The last check of a stored copy is the `checked` of `secondary.checked` where that file gave the
/// deadline, and none where the file is absent, names another serial, or names a check before the
/// transfer, so a start never shows a check that the deadline does not follow.
#[test]
fn the_last_check_follows_the_deadline() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    load(root, 2, at(2_000));
    let checked = |root: &Path| {
        read(root, &id(), &apex(), Signer::Refused)
            .unwrap()
            .unwrap()
            .checked()
    };
    assert_eq!(checked(root), None, "no secondary.checked");
    check(root, 2, at(3_000));
    assert_eq!(checked(root), Some(at(60)));
    check(root, 3, at(3_000));
    assert_eq!(checked(root), None, "another serial");
    stage(root, &id(), &copy(2), from(), at(100), at(2_000), MARK)
        .unwrap()
        .install()
        .unwrap();
    check(root, 2, at(3_000));
    let stored = read(root, &id(), &apex(), Signer::Refused)
        .unwrap()
        .unwrap();
    assert_eq!(stored.checked(), None, "a check before the transfer");
    assert_eq!(stored.deadline(), at(2_000));
}

/// A copy whose header does not read, whose records break a rule of a copy, or which is not UTF-8
/// is damaged: its read fails, it goes aside over an older one, and the next read finds no copy.
/// So are a mark that does not read, a form that this build does not know, such as one that a
/// newer build wrote, and a copy of form 2 whose first line names form 1.
#[test]
fn a_copy_that_does_not_read_goes_aside() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    load(root, 1, at(600));
    let good = std::fs::read_to_string(path(root, &id())).unwrap();
    let mark = "secondary.zone: line 6 does not hold `;zonemd=` with a value that reads";
    let form = "secondary.zone: line 1 is not `;tadoru secondary copy, form 1`, \
                `;tadoru secondary copy, form 2` or `;tadoru secondary copy, form 3`";
    let cases: [(Vec<u8>, &str); 9] = [
        (
            good.replace(";serial=1\n", ";serial=one\n").into_bytes(),
            "secondary.zone: line 2 does not hold `;serial=` with a value that reads",
        ),
        (good.replacen(";tadoru", ";other", 1).into_bytes(), form),
        (good.replacen("form 2", "form 4", 1).into_bytes(), form),
        (
            good.replace(";zonemd=absent\n", ";zonemd=verified 1 3\n")
                .into_bytes(),
            mark,
        ),
        (
            good.replace(";zonemd=absent\n", ";zonemd=Absent\n")
                .into_bytes(),
            mark,
        ),
        (good.replace(";zonemd=absent\n", "").into_bytes(), mark),
        (good.replacen("form 2\n", "form 1\n", 1).into_bytes(), mark),
        (
            format!("{good}www.example.net. 300 IN A 192.0.2.9\n").into_bytes(),
            "example.net",
        ),
        (vec![0xff, 0xfe, b'\n'], "is not UTF-8 text"),
    ];
    for (bytes, words) in cases {
        std::fs::write(path(root, &id()), &bytes).unwrap();
        let unread = read(root, &id(), &apex(), Signer::Refused).expect_err(words);
        assert!(unread.damaged(), "{unread}");
        assert!(unread.to_string().contains(words), "{unread}");
        assert!(set_aside(root, &id()).unwrap());
        assert_eq!(std::fs::read(damaged_path(root, &id())).unwrap(), bytes);
        assert!(!path(root, &id()).exists());
        assert_eq!(started(root), None);
        load(root, 1, at(600));
    }
    assert_eq!(started(root), Some((1, at(600), None)), "the control");
    let staying = std::fs::read(damaged_path(root, &id())).unwrap();
    std::fs::remove_file(path(root, &id())).unwrap();
    assert!(!set_aside(root, &id()).unwrap(), "no copy to move");
    assert_eq!(std::fs::read(damaged_path(root, &id())).unwrap(), staying);
}

/// A copy whose text passes the 32 MiB of a zone file is written, and reads back whole: 540 sets
/// of text of 64,000 octets each.
#[test]
fn a_copy_past_the_text_of_a_zone_file_reads_back() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let base = zone::Zone::read(
        id(),
        apex(),
        "$TTL 300\n@ IN SOA ns admin 9 3600 600 604800 300\n@ IN NS ns\nns IN A 10.0.0.53\n",
    )
    .unwrap();
    let mut records: Vec<dns_proto::Record<'static>> = base.holds().cloned().collect();
    let strings = vec![vec![b'a'; 250]; 256];
    let mut wire = Vec::new();
    for string in &strings {
        wire.push(u8::try_from(string.len()).unwrap());
        wire.extend_from_slice(string);
    }
    let data = dns_proto::RData::parse(&wire, dns_proto::RecordType::TXT, 0..wire.len())
        .unwrap()
        .into_owned();
    for at in 0..540 {
        let owner = Name::from_text(&format!("t{at}.corp.example")).unwrap();
        records.push(dns_proto::Record::new(
            owner,
            dns_proto::Class::IN,
            dns_proto::Ttl::new(300).unwrap(),
            data.clone(),
        ));
    }
    let big = Copy::whole(id(), apex(), records).unwrap();
    stage(root, &id(), &big, from(), at(0), at(600), MARK)
        .unwrap()
        .install()
        .unwrap();
    let length = std::fs::metadata(path(root, &id())).unwrap().len();
    assert!(length > 32 * 1024 * 1024, "{length}");
    let stored = read(root, &id(), &apex(), Signer::Refused)
        .unwrap()
        .unwrap();
    assert!(stored.copy().received().eq(big.received()));
    assert_eq!(stored.deadline(), at(600));
}

/// A file one octet past the bound of the text of a copy is damaged before it is read, and so is
/// one far past it.
#[test]
fn a_file_past_the_bound_of_a_copy_is_damaged() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    load(root, 1, at(600));
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(path(root, &id()))
        .unwrap();
    for length in [Copy::MAX_TEXT + 1, Copy::MAX_TEXT * 2] {
        // Sparse: the file holds no octet on the disk past its text.
        file.set_len(length).unwrap();
        let unread = read(root, &id(), &apex(), Signer::Refused).expect_err("too large");
        let CopyUnread::Place(PlaceError::TooLarge {
            length: found,
            limit,
            ..
        }) = &unread
        else {
            panic!("{unread}");
        };
        assert_eq!((*found, *limit), (length, 13_214_001_539));
        assert!(unread.damaged());
    }
}

/// A directory at the place of the copy is a damaged place: it goes aside over an older damaged
/// copy, and the next load stands where it stood.
#[test]
fn a_directory_at_the_copy_goes_aside() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    load(root, 1, at(600));
    std::fs::remove_file(path(root, &id())).unwrap();
    std::fs::create_dir(path(root, &id())).unwrap();
    std::fs::write(path(root, &id()).join("inside"), "x").unwrap();
    let unread = read(root, &id(), &apex(), Signer::Refused).expect_err("a directory");
    assert!(
        matches!(&unread, CopyUnread::Place(PlaceError::Directory(_))),
        "{unread}"
    );
    assert!(unread.damaged());
    // An older damaged copy, a file, which the directory replaces.
    std::fs::write(damaged_path(root, &id()), "older").unwrap();
    assert!(set_aside(root, &id()).unwrap());
    assert!(damaged_path(root, &id()).join("inside").exists());
    load(root, 2, at(900));
    assert_eq!(started(root), Some((2, at(900), None)));
}

/// A named pipe at `path`, by the command, as rustix offers no `mkfifoat` on every Unix.
fn fifo(path: &Path) {
    let made = std::process::Command::new("mkfifo")
        .arg(path)
        .status()
        .expect("mkfifo runs on every Unix");
    assert!(made.success(), "mkfifo said {made}");
}

/// A link or a named pipe at the copy, and a link at the directory of the zone or at `zones`, is
/// refused unread and not damaged, and nothing waits on the pipe. A link at `secondary.checked`
/// counts for nothing. An install renames over a link at the copy, and never writes its target.
#[test]
fn a_place_that_is_not_a_file_of_its_own_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("state");
    std::fs::create_dir(&root).unwrap();
    let elsewhere = dir.path().join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    load(&root, 1, at(600));
    let target = elsewhere.join("copy");
    std::fs::copy(path(&root, &id()), &target).unwrap();

    // A link at the copy, which points at a copy that reads.
    std::fs::remove_file(path(&root, &id())).unwrap();
    std::os::unix::fs::symlink(&target, path(&root, &id())).unwrap();
    let unread = read(&root, &id(), &apex(), Signer::Refused).expect_err("a link");
    assert!(
        matches!(&unread, CopyUnread::Place(PlaceError::Link(at)) if *at == path(&root, &id()))
    );
    assert!(!unread.damaged());
    let before = std::fs::read(&target).unwrap();
    load(&root, 2, at(900));
    assert_eq!(std::fs::read(&target).unwrap(), before, "the target stays");
    assert_eq!(started(&root).map(|(serial, ..)| serial), Some(2));

    // A link at `secondary.checked`, to a check that would read.
    check(&root, 2, at(5_000));
    std::fs::copy(checked_path(&root, &id()), elsewhere.join("checked")).unwrap();
    std::fs::remove_file(checked_path(&root, &id())).unwrap();
    std::os::unix::fs::symlink(elsewhere.join("checked"), checked_path(&root, &id())).unwrap();
    let stored = read(&root, &id(), &apex(), Signer::Refused)
        .unwrap()
        .unwrap();
    assert!(matches!(
        stored.unchecked(),
        Some(Unchecked::Place(PlaceError::Link(_)))
    ));
    assert_eq!(
        stored.deadline(),
        at(900),
        "the header, not the linked check"
    );

    // A named pipe at the copy.
    std::fs::remove_file(path(&root, &id())).unwrap();
    fifo(&path(&root, &id()));
    let unread = read(&root, &id(), &apex(), Signer::Refused).expect_err("a pipe");
    assert!(matches!(
        unread,
        CopyUnread::Place(PlaceError::NotRegular(_))
    ));
    assert!(!unread.damaged());

    // A link at the directory of the zone.
    let moved = elsewhere.join("corp");
    std::fs::rename(root.join("zones/corp"), &moved).unwrap();
    std::os::unix::fs::symlink(&moved, root.join("zones/corp")).unwrap();
    assert!(matches!(
        read(&root, &id(), &apex(), Signer::Refused),
        Err(CopyUnread::Place(PlaceError::DirectoryLink(_)))
    ));
    assert!(matches!(
        stage(&root, &id(), &copy(3), from(), at(0), at(900), MARK),
        Err(PlaceError::DirectoryLink(_))
    ));
    assert!(matches!(
        write_checked(
            &root,
            &id(),
            &Checked::new(Serial::new(3), at(0), at(9), from())
        ),
        Err(PlaceError::DirectoryLink(_))
    ));
    assert!(matches!(
        remove(&root, &id()),
        Err(PlaceError::DirectoryLink(_))
    ));
    let written: Vec<_> = std::fs::read_dir(&moved)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .filter(|name| name.to_string_lossy().ends_with(".tmp"))
        .collect();
    assert_eq!(
        written,
        Vec::<std::ffi::OsString>::new(),
        "nothing written through the link"
    );
    assert!(
        checked_path(&root, &id()).is_symlink(),
        "nothing removed through the link"
    );

    // A file where `zones` belongs.
    let other = dir.path().join("other");
    std::fs::create_dir(&other).unwrap();
    std::fs::write(other.join("zones"), "").unwrap();
    assert!(matches!(
        read(&other, &id(), &apex(), Signer::Refused),
        Err(CopyUnread::Place(PlaceError::NotDirectory(_)))
    ));
    // No state root, and no `zones`: no copy.
    assert_eq!(started(&dir.path().join("none")), None);
    assert_eq!(started(&elsewhere), None);
}

/// A copy swapped for a named pipe between the look and the open is refused, and nothing waits on
/// the pipe.
#[test]
fn a_copy_swapped_after_the_look_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    load(&root, 1, at(600));
    let place = path(&root, &id());
    let swapped = place.clone();
    LOOKED.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            std::fs::remove_file(&swapped).unwrap();
            fifo(&swapped);
        }));
    });
    let unread = read(&root, &id(), &apex(), Signer::Refused).expect_err("swapped");
    assert!(
        matches!(&unread, CopyUnread::Place(PlaceError::NotRegular(_))),
        "{unread}"
    );
    // Swapped for another regular file of the same text: another inode, made while the first
    // stands, so the system cannot give it the same one.
    std::fs::remove_file(&place).unwrap();
    load(&root, 1, at(600));
    let swapped = place.clone();
    LOOKED.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            let side = swapped.with_extension("side");
            std::fs::copy(&swapped, &side).unwrap();
            std::fs::rename(&side, &swapped).unwrap();
        }));
    });
    assert!(matches!(
        read(&root, &id(), &apex(), Signer::Refused),
        Err(CopyUnread::Place(PlaceError::Changed(_)))
    ));
    assert_eq!(started(&root), Some((1, at(600), None)), "the control");
}

/// A write that fails at each step: the write of the temporary file leaves nothing, a rename leaves
/// the copy that stood and no temporary file, and a sync of the directory after the rename fails
/// with the new copy in place.
#[test]
fn a_write_that_fails_at_each_step_leaves_what_it_says() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    load(root, 1, at(600));

    FAIL.with(|fail| *fail.borrow_mut() = Some(Fail::Write));
    assert!(matches!(
        stage(root, &id(), &copy(2), from(), at(0), at(900), MARK),
        Err(PlaceError::Io { .. })
    ));
    assert_eq!(temporaries(root), Vec::<String>::new());
    assert_eq!(started(root), Some((1, at(600), None)));

    let staged = stage(root, &id(), &copy(2), from(), at(0), at(900), MARK).unwrap();
    FAIL.with(|fail| *fail.borrow_mut() = Some(Fail::Rename));
    assert!(matches!(staged.install(), Err(PlaceError::Io { .. })));
    assert_eq!(temporaries(root), Vec::<String>::new());
    assert_eq!(started(root), Some((1, at(600), None)));

    let staged = stage(root, &id(), &copy(2), from(), at(0), at(900), MARK).unwrap();
    FAIL.with(|fail| *fail.borrow_mut() = Some(Fail::Sync));
    let failed = staged.install();
    assert!(
        matches!(&failed, Err(PlaceError::Io { path, .. }) if *path == root.join("zones/corp")),
        "{failed:?}"
    );
    assert_eq!(temporaries(root), Vec::<String>::new());
    assert_eq!(started(root), Some((2, at(900), None)), "the copy stands");

    FAIL.with(|fail| *fail.borrow_mut() = Some(Fail::Write));
    assert!(
        write_checked(
            root,
            &id(),
            &Checked::new(Serial::new(2), at(0), at(9), from())
        )
        .is_err()
    );
    assert_eq!(temporaries(root), Vec::<String>::new());
    assert!(!checked_path(root, &id()).exists());
}

/// The deletion takes the copy, its check and their temporary files, keeps a damaged copy and the
/// files of other zones, and a second deletion finds nothing. A start deletes the files of each
/// zone that is not a secondary of its revision.
#[test]
fn the_files_of_a_zone_that_left_go() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    load(root, 1, at(600));
    check(root, 1, at(700));
    std::fs::write(damaged_path(root, &id()), "kept").unwrap();
    std::fs::write(root.join("zones/corp/.secondary.zone.7.0.tmp"), "").unwrap();
    std::fs::write(root.join("zones/corp/stub.zone"), "other").unwrap();
    std::fs::write(root.join("zones/corp/.stub.zone.7.0.tmp"), "other").unwrap();
    assert!(remove(root, &id()).unwrap());
    assert_eq!(
        names(root),
        [".stub.zone.7.0.tmp", "secondary.zone.damaged", "stub.zone"]
    );
    assert!(!remove(root, &id()).unwrap());

    let kept = ZoneId::new("kept").unwrap();
    let gone = ZoneId::new("gone").unwrap();
    for zone in [&kept, &gone] {
        stage(root, zone, &copy(1), from(), at(0), at(600), MARK)
            .unwrap()
            .install()
            .unwrap();
    }
    std::fs::create_dir_all(root.join("zones/Not A Zone")).unwrap();
    let kept_set: BTreeSet<ZoneId> = [kept.clone()].into_iter().collect();
    let swept = remove_all_but(root, &kept_set).unwrap();
    assert_eq!(swept.removed(), std::slice::from_ref(&gone));
    assert!(swept.failed().is_empty(), "{:?}", swept.failed());
    assert!(path(root, &kept).exists());
    assert!(!path(root, &gone).exists());
    let empty = tempfile::tempdir().unwrap();
    assert_eq!(
        remove_all_but(empty.path(), &kept_set).unwrap().removed(),
        []
    );
}

/// The sweep of a start goes on past a zone directory that holds nothing of a secondary: a link at
/// `zones/aaa`, to a directory with a copy, and a file at `zones/abc`, beside a stale copy at
/// `zones/bbb`, whose files go. The copy behind the link stays. A zone whose files cannot go, here
/// one whose directory the system refuses to open, also to root, is named with why, and the sweep
/// goes on past it.
#[test]
fn the_sweep_goes_on_past_a_zone_that_fails() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("state");
    std::fs::create_dir(&root).unwrap();
    let elsewhere = dir.path().join("elsewhere");
    let (aaa, bbb, ccc) = (
        ZoneId::new("aaa").unwrap(),
        ZoneId::new("bbb").unwrap(),
        ZoneId::new("ccc").unwrap(),
    );
    for zone in [&aaa, &bbb, &ccc] {
        stage(&root, zone, &copy(1), from(), at(0), at(600), MARK)
            .unwrap()
            .install()
            .unwrap();
    }
    std::fs::rename(root.join("zones/aaa"), &elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, root.join("zones/aaa")).unwrap();
    std::fs::write(root.join("zones/abc"), "a file").unwrap();
    // The open of the directory of ccc is refused, so its copy cannot go.
    super::place::hooks::BENEATH.with(|next| {
        *next.borrow_mut() = Some((String::from("ccc"), rustix::io::Errno::ACCESS));
    });
    let swept = remove_all_but(&root, &BTreeSet::new()).unwrap();
    assert_eq!(swept.removed(), std::slice::from_ref(&bbb));
    assert!(!path(&root, &bbb).exists());
    assert!(
        elsewhere.join(COPY).exists(),
        "nothing deleted through the link"
    );
    let [(failed, why)] = swept.failed() else {
        panic!("{:?}", swept.failed());
    };
    assert_eq!(failed, &ccc);
    assert!(matches!(why, PlaceError::Io { .. }), "{why}");
    assert!(path(&root, &ccc).exists());
}

/// A check of an older copy at the same serial never gives the deadline of a newer one: a copy at
/// serial 1 with the header H1, checked to a far deadline C; then the copy set aside, or a load of
/// serial 1 again whose check fails to write, or one whose check writes and whose witness row then
/// fails; then a load of serial 1 with H2, before C. The start gives H2 or the deadline of the
/// check of that load.
#[test]
fn a_check_of_an_older_copy_at_the_same_serial_never_counts() {
    let (h1, h2, far) = (at(1_000), at(2_000), at(900_000));
    let older = |root: &Path| {
        load(root, 1, h1);
        check(root, 1, far);
        assert_eq!(started(root), Some((1, far, None)));
    };
    // Set aside, then loaded again.
    let dir = tempfile::tempdir().unwrap();
    older(dir.path());
    assert!(set_aside(dir.path(), &id()).unwrap());
    assert!(!checked_path(dir.path(), &id()).exists());
    load(dir.path(), 1, h2);
    assert_eq!(started(dir.path()), Some((1, h2, None)));

    // Loaded again, and the check of the load fails to write.
    let dir = tempfile::tempdir().unwrap();
    older(dir.path());
    load(dir.path(), 1, h2);
    FAIL.with(|fail| *fail.borrow_mut() = Some(Fail::Write));
    assert!(
        write_checked(
            dir.path(),
            &id(),
            &Checked::new(Serial::new(1), at(0), h2, from())
        )
        .is_err()
    );
    assert_eq!(started(dir.path()), Some((1, h2, None)));

    // Loaded again, its check written, and its witness row failed after it: the check of that
    // load gives the deadline, which is neither H2 nor C.
    let dir = tempfile::tempdir().unwrap();
    older(dir.path());
    load(dir.path(), 1, h2);
    write_checked(
        dir.path(),
        &id(),
        &Checked::new(Serial::new(1), at(0), at(3_000), from()),
    )
    .unwrap();
    assert_eq!(started(dir.path()), Some((1, at(3_000), None)));
}

/// A directory, with a file in it, where `secondary.checked` belongs blocks nothing: an install
/// moves it aside for a person and the new copy loads, a check writes over its place, and a move
/// aside of the copy does the same with it, and with a directory at `secondary.zone.damaged`. A
/// second directory goes aside under the next name.
#[test]
fn a_directory_at_the_check_or_the_damaged_copy_goes_aside() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let place = root.join("zones/corp");
    // A directory where the file `name` belongs, in place of the file where one stands.
    let folder = |name: &str| {
        std::fs::remove_file(place.join(name)).ok();
        std::fs::create_dir(place.join(name)).unwrap();
        std::fs::write(place.join(name).join("inside"), name).unwrap();
    };
    load(root, 1, at(600));
    folder(CHECKED);
    load(root, 2, at(900));
    assert_eq!(started(root), Some((2, at(900), None)));
    assert!(place.join("secondary.checked.aside/inside").is_file());

    folder(CHECKED);
    check(root, 2, at(1_200));
    assert_eq!(started(root), Some((2, at(1_200), None)));
    assert!(place.join("secondary.checked.aside.2/inside").is_file());

    folder(CHECKED);
    folder(DAMAGED);
    assert!(set_aside(root, &id()).unwrap());
    assert!(damaged_path(root, &id()).is_file(), "the copy went aside");
    assert!(place.join("secondary.checked.aside.3/inside").is_file());
    assert!(place.join("secondary.zone.damaged.aside/inside").is_file());
    assert_eq!(started(root), None);
    load(root, 3, at(1_500));
    assert_eq!(started(root), Some((3, at(1_500), None)));

    // The deletion of the files of a zone that left keeps a directory there for a person too.
    folder(CHECKED);
    assert!(remove(root, &id()).unwrap());
    assert!(place.join("secondary.checked.aside.4/inside").is_file());
    assert!(!path(root, &id()).exists());
}

/// What stands at the place of the copy decides whether it goes aside: a file past the bound of a
/// copy does, and a file that the memory cannot hold does not, because the next load renames over
/// it.
#[test]
fn a_file_that_the_memory_cannot_hold_is_not_damaged() {
    let path = PathBuf::from("zones/corp/secondary.zone");
    let too_large = CopyUnread::Place(PlaceError::TooLarge {
        path: path.clone(),
        length: Copy::MAX_TEXT + 1,
        limit: Copy::MAX_TEXT,
    });
    let no_room = CopyUnread::Place(PlaceError::NoRoom {
        path,
        length: Copy::MAX_TEXT,
    });
    assert!(too_large.damaged());
    assert!(!no_room.damaged());
}

/// A `secondary.checked` of the serial of the copy and of a check before its transfer counts for
/// nothing, beside the control of a check at the time of the transfer, which counts. And one of
/// another serial counts for nothing too.
#[test]
fn a_check_before_the_transfer_counts_for_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    // The copy came at at(0).
    load(root, 1, at(1_000));
    let hand = |serial: u32, checked: SystemTime| {
        write_checked(
            root,
            &id(),
            &Checked::new(Serial::new(serial), checked, at(900_000), from()),
        )
        .unwrap();
        started(root)
    };
    assert_eq!(
        hand(1, at(0) - Duration::from_secs(1)),
        Some((
            1,
            at(1_000),
            Some("secondary.checked names a check before the transfer of the copy".to_owned())
        ))
    );
    assert_eq!(hand(1, at(0)), Some((1, at(900_000), None)), "the control");
    assert_eq!(
        hand(2, at(60)),
        Some((
            1,
            at(1_000),
            Some("secondary.checked names the serial 2, not the serial of the copy".to_owned())
        ))
    );
}

/// The names of the temporary files of a secondary, and names that are not.
#[test]
fn a_stray_is_a_temporary_file_of_a_secondary_alone() {
    for name in [
        ".secondary.zone.1.0.tmp",
        ".secondary.zone.4194304.18446744073709551615.tmp",
        ".secondary.checked.12.3.tmp",
    ] {
        assert!(stray(name), "{name}");
    }
    for name in [
        "secondary.zone",
        "secondary.zone.damaged",
        "secondary.checked",
        ".stub.zone.1.0.tmp",
        "secondary.zone.1.0.tmp",
        ".secondary.zone.1.tmp",
        ".secondary.zone.x.0.tmp",
        ".secondary.zone.1.0.tmp.tmp",
        ".secondary.zone..0.tmp",
        ".secondary.zone.damaged.1.0.tmp",
    ] {
        assert!(!stray(name), "{name}");
    }
}

/// `set_expires` changes the stamp of the deadline of a staged copy and nothing else: the text is
/// the one that a stage with that deadline writes, the header reads the new deadline, and the
/// install puts it in place. A copy in place already takes no stamp, and a stamp of another width
/// is refused and writes nothing. Break: a write at another offset, a write with no check of the
/// width, or a write after the install.
#[test]
fn set_expires_puts_its_deadline_in_the_staged_header_alone() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let mut staged = stage(root, &id(), &copy(1), from(), at(0), at(600), MARK).unwrap();
    staged
        .set_expires(at(900) + Duration::from_millis(400))
        .unwrap();
    let text = std::fs::read_to_string(staged.path()).unwrap();
    assert_eq!(text, copy(1).to_text(from(), at(0), at(900), MARK));
    assert_eq!(CopyHeader::read(&text).unwrap().expires(), at(900));
    staged.install().unwrap();
    assert_eq!(
        started(root).map(|(serial, deadline, _)| (serial, deadline)),
        Some((1, at(900)))
    );

    // A deadline past the year 9999 writes a stamp of five digits of year, which no deadline of
    // four digits replaces.
    let far = UNIX_EPOCH + Duration::from_secs(253_402_300_800);
    let mut wide = stage(root, &id(), &copy(2), from(), at(0), far, MARK).unwrap();
    let before = std::fs::read(wide.path()).unwrap();
    let refused = wide.set_expires(at(1200)).unwrap_err();
    assert!(refused.to_string().contains("not as wide"), "{refused}");
    assert_eq!(std::fs::read(wide.path()).unwrap(), before);
    drop(wide);

    let staged = stage(root, &id(), &copy(3), from(), at(0), at(600), MARK).unwrap();
    let path = staged.path();
    let mut placed = staged;
    placed.temporary.take();
    std::fs::remove_file(&path).unwrap();
    let gone = placed.set_expires(at(900)).unwrap_err();
    assert!(gone.to_string().contains("in place already"), "{gone}");
}

/// The write of a stamp goes through the held directory: a link at the name of the temporary file
/// is not followed, and the file that it names keeps its bytes. Break: an open that follows a link.
#[test]
fn set_expires_follows_no_link() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let mut staged = stage(root, &id(), &copy(1), from(), at(0), at(600), MARK).unwrap();
    let path = staged.path();
    let aside = dir.path().join("aside");
    let bytes = std::fs::read(&path).unwrap();
    std::fs::write(&aside, &bytes).unwrap();
    std::fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink(&aside, &path).unwrap();
    assert!(staged.set_expires(at(900)).is_err());
    assert_eq!(std::fs::read(&aside).unwrap(), bytes);
}

/// A copy that a TSIG key signed stages in form 3, its deadline still moves in place, and a start
/// reads the key back from its header.
#[test]
fn a_keyed_stage_names_its_key_and_its_deadline_moves() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let key = Name::from_text("xfr.corp.").unwrap();
    let mut staged = stage_keyed(
        root,
        &id(),
        &copy(1),
        from(),
        at(0),
        at(600),
        MARK,
        Some(&key),
        CopyOver::Tcp,
    )
    .unwrap();
    staged.set_expires(at(900)).unwrap();
    staged.install().unwrap();
    let text = std::fs::read_to_string(path(root, &id())).unwrap();
    assert!(
        text.starts_with(
            ";tadoru secondary copy, form 3\n;serial=1\n;from=10.0.0.53:53\n\
             ;transferred=2026-11-29T10:00:00Z\n;expires=2026-11-29T10:15:00Z\n;zonemd=absent\n\
             ;tsig=xfr.corp.\n"
        ),
        "{text}"
    );
    let stored = read(root, &id(), &apex(), Signer::Refused)
        .unwrap()
        .unwrap();
    assert_eq!(stored.header().key(), Some(&key));
    assert_eq!(stored.deadline(), at(900));
}
