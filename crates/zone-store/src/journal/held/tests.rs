#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::time::Duration;

use dns_proto::{Class, Name, RData, Record, Ttl};
use zone::journal::{Added, Addition, Kind};

use super::*;
use crate::journal::{
    FrozenJournal, Header, Journal, JournalFileError, Transaction, frozen_zones, new_id,
};

/// How long a read may take before the test calls it a hang.
const DEADLINE: Duration = Duration::from_secs(20);

fn zone(id: &str) -> ZoneId {
    ZoneId::new(id).unwrap()
}

/// The place of the journal of `id` under `root`, with the directories above it made.
fn place(root: &Path, id: &str) -> PathBuf {
    let directory = root.join("zones").join(id);
    std::fs::create_dir_all(&directory).unwrap();
    directory.join("updates.jnl")
}

/// The change at `sequence`, which adds one address.
fn change(sequence: u64) -> Transaction {
    let name = Name::from_text(&format!("host{sequence}.home.arpa")).unwrap();
    let record = Record::new(
        name,
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::A([192, 0, 2, 5].into()),
    );
    Transaction {
        kind: Kind::Change,
        sequence,
        serial_before: dns_proto::Serial::new(7),
        serial_after: dns_proto::Serial::new(7),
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

/// A journal of `id` under `root` of `changes` changes, then a freeze at serial 7.
fn journal_of(root: &Path, id: &str, changes: u64) {
    std::fs::create_dir_all(root).unwrap();
    let header = Header {
        zone: zone(id),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    let mut journal = Journal::create(&root.join("zones"), &header).unwrap();
    for sequence in 1..=changes {
        journal.append(&change(sequence)).unwrap();
    }
    journal
        .append(&Transaction::freeze(
            changes + 1,
            dns_proto::Serial::new(7),
            1_791_374_400,
            [5; 16],
        ))
        .unwrap();
}

/// A journal of `id` under `root` that ends in a freeze at serial 7, its one frame.
fn frozen_journal(root: &Path, id: &str) {
    journal_of(root, id, 0);
}

/// A named pipe at `path`. `mkfifo` the command, as rustix does not offer `mkfifoat` on Apple
/// platforms.
fn fifo(path: &Path) {
    let made = std::process::Command::new("mkfifo")
        .arg(path)
        .status()
        .expect("mkfifo runs on every Unix");
    assert!(made.success(), "mkfifo said {made}");
}

/// `run` on a thread of its own, and its answer, or a failure of the test where it does not answer
/// within [`DEADLINE`]: a read that waits for the writer of a pipe never answers.
fn within_deadline<T: Send + 'static>(run: impl FnOnce() -> T + Send + 'static) -> T {
    let (send, answer) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = send.send(run());
    });
    answer
        .recv_timeout(DEADLINE)
        .expect("the read answers, rather than wait for ever")
}

/// Call `swap` between the look at a journal and its open, on this thread, until the guard drops.
fn between_look_and_open(swap: impl FnMut() + 'static) -> impl Drop {
    struct Cleared;
    impl Drop for Cleared {
        fn drop(&mut self) {
            super::hooks::LOOKED.with(|hook| hook.borrow_mut().take());
        }
    }
    super::hooks::LOOKED.with(|hook| *hook.borrow_mut() = Some(Box::new(swap)));
    Cleared
}

/// A regular journal reads whole, and a place where nothing stands reads as nothing at each step:
/// no state root, no `zones`, no directory of the zone and no journal in it.
#[test]
fn a_journal_reads_whole_and_nothing_reads_as_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("state");
    assert_eq!(read(&root, &zone("home-arpa")).unwrap(), None);
    std::fs::create_dir(&root).unwrap();
    assert_eq!(read(&root, &zone("home-arpa")).unwrap(), None);
    std::fs::create_dir(root.join("zones")).unwrap();
    assert_eq!(read(&root, &zone("home-arpa")).unwrap(), None);
    let path = place(&root, "home-arpa");
    assert_eq!(read(&root, &zone("home-arpa")).unwrap(), None);
    std::fs::write(&path, b"TADORUJ1 and more").unwrap();
    assert_eq!(
        read(&root, &zone("home-arpa")).unwrap().as_deref(),
        Some(&b"TADORUJ1 and more"[..])
    );
    // A trailing slash on the state root names the same root.
    let slashed = PathBuf::from(format!("{}/", root.display()));
    assert_eq!(
        read(&slashed, &zone("home-arpa")).unwrap().as_deref(),
        Some(&b"TADORUJ1 and more"[..])
    );
}

/// A named pipe or a socket at the place is refused at once, unopened, with its words, and no read
/// waits for the writer of the pipe. The seam between the look and the open never runs for them, so
/// the look refused them before any open. The control: a regular file at the same place reads, and
/// the seam runs for it.
/// Breaks run: drop the look before the open, and the seam runs for the pipe and the socket; drop
/// `O_NONBLOCK` as well, and the read waits past the deadline; drop the look and the check of the
/// kind of the descriptor, and the pipe reads as an empty journal.
#[test]
fn a_named_pipe_or_a_socket_at_the_place_is_refused_and_never_waited_on() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let path = place(&root, "home-arpa");
    for case in ["pipe", "socket"] {
        let _socket = match case {
            "pipe" => {
                fifo(&path);
                None
            }
            _ => Some(std::os::unix::net::UnixListener::bind(&path).unwrap()),
        };
        let read_root = root.clone();
        let (answer, opened) = within_deadline(move || read_watched(&read_root));
        match answer {
            Err(Unread::NotRegular(at)) => assert_eq!(at, path, "{case}"),
            other => panic!("{case}: {other:?}"),
        }
        assert!(!opened, "{case}: the seam before the open ran");
        std::fs::remove_file(&path).unwrap();
    }
    std::fs::write(&path, b"journal").unwrap();
    let (answer, opened) = read_watched(&root);
    assert_eq!(answer.unwrap().as_deref(), Some(&b"journal"[..]));
    assert!(opened, "the control: the seam before the open ran");
}

/// The read of the journal of `home-arpa` under `root`, and whether it reached the seam between
/// the look and the open.
fn read_watched(root: &Path) -> (Result<Option<Vec<u8>>, Unread>, bool) {
    let reached = std::rc::Rc::new(std::cell::Cell::new(false));
    let seen = std::rc::Rc::clone(&reached);
    let hook = between_look_and_open(move || seen.set(true));
    let answer = read(root, &zone("home-arpa"));
    drop(hook);
    (answer, reached.get())
}

/// A link at the place is refused, and so is a link at the directory of the zone or at `zones`,
/// with the words of a directory, and the file it points at is not read, though it is a journal
/// that reads. The control: the same file at the place reads.
/// Break: drop `O_NOFOLLOW` from the open of the journal and its look, or from the open of a
/// directory, and the read takes the file that the link points at.
#[test]
fn a_link_at_each_step_is_refused_and_not_followed() {
    let dir = tempfile::tempdir().unwrap();
    let elsewhere = dir.path().join("elsewhere");
    frozen_journal(&elsewhere, "home-arpa");
    let target = elsewhere.join("zones/home-arpa/updates.jnl");

    let root = dir.path().join("journal-link");
    let path = place(&root, "home-arpa");
    std::os::unix::fs::symlink(&target, &path).unwrap();
    match read(&root, &zone("home-arpa")) {
        Err(Unread::Link(at)) => assert_eq!(at, path),
        other => panic!("{other:?}"),
    }
    std::fs::remove_file(&path).unwrap();
    std::fs::copy(&target, &path).unwrap();
    assert_eq!(
        read(&root, &zone("home-arpa")).unwrap(),
        Some(std::fs::read(&target).unwrap())
    );

    let root = dir.path().join("zone-link");
    std::fs::create_dir_all(root.join("zones")).unwrap();
    let linked = root.join("zones/home-arpa");
    std::os::unix::fs::symlink(elsewhere.join("zones/home-arpa"), &linked).unwrap();
    match read(&root, &zone("home-arpa")) {
        Err(Unread::DirectoryLink(at)) => assert_eq!(at, linked),
        other => panic!("{other:?}"),
    }

    let root = dir.path().join("zones-link");
    std::fs::create_dir_all(&root).unwrap();
    std::os::unix::fs::symlink(elsewhere.join("zones"), root.join("zones")).unwrap();
    match read(&root, &zone("home-arpa")) {
        Err(Unread::DirectoryLink(at)) => assert_eq!(at, root.join("zones")),
        other => panic!("{other:?}"),
    }
    match zones(&root) {
        Err(Unread::DirectoryLink(at)) => assert_eq!(at, root.join("zones")),
        other => panic!("{other:?}"),
    }
}

/// A journal swapped between the look and the open is refused: another regular file, which is not
/// the file of the look, and a pipe, which its descriptor refuses, opened with no wait. The journal
/// is moved aside, not deleted, so the file swapped in cannot take its inode. The control: with no
/// swap, the journal reads.
/// Breaks run: drop the check of the device and the inode, and the other file reads; drop the
/// check of the kind of the descriptor, and the pipe reads as an empty journal; drop `O_NONBLOCK`,
/// and the read of the pipe waits past the deadline.
#[test]
fn a_journal_swapped_after_its_look_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let path = place(&root, "home-arpa");
    std::fs::write(&path, b"journal").unwrap();
    let other = dir.path().join("other");
    std::fs::write(&other, b"another file").unwrap();
    for case in ["file", "pipe"] {
        let (swapped, from) = (path.clone(), other.clone());
        let aside = dir.path().join(format!("aside-{case}"));
        let read_root = root.clone();
        // The seam is of the thread that reads, which the deadline watches.
        let answer = within_deadline(move || {
            let _hook = between_look_and_open(move || {
                std::fs::rename(&swapped, &aside).unwrap();
                match case {
                    "file" => std::fs::copy(&from, &swapped).map(|_| ()).unwrap(),
                    _ => fifo(&swapped),
                }
            });
            read(&read_root, &zone("home-arpa"))
        });
        match (case, answer) {
            ("file", Err(Unread::Changed(at))) | ("pipe", Err(Unread::NotRegular(at))) => {
                assert_eq!(at, path, "{case}");
            }
            (case, other) => panic!("{case}: {other:?}"),
        }
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, b"journal").unwrap();
    }
    assert_eq!(
        read(&root, &zone("home-arpa")).unwrap().as_deref(),
        Some(&b"journal"[..])
    );
}

/// A journal has no bound of its own: one of a thousand real frames, of more than 64 KiB, reads
/// whole, and the frozen zones read it frozen at its last frame.
/// Break: a bound of 64 KiB on the read, and the journal is refused.
#[test]
fn a_long_journal_reads_whole() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    journal_of(&root, "home-arpa", 1_000);
    let bytes = std::fs::read(root.join("zones/home-arpa/updates.jnl")).unwrap();
    assert!(bytes.len() > 64 * 1024, "{}", bytes.len());
    assert_eq!(read(&root, &zone("home-arpa")).unwrap(), Some(bytes));
    let frozen = frozen_zones(&root).unwrap();
    let [(id, FrozenJournal::Whole(freeze))] = &frozen[..] else {
        panic!("{frozen:?}");
    };
    assert_eq!((id.as_str(), freeze.sequence), ("home-arpa", 1_001));
}

/// The read holds the length that the descriptor gave: a file that grew past it is refused as
/// changed, and a file of that length reads.
/// Break: drop the check of the length after the read, and the 17 octets read.
#[test]
fn a_file_that_grew_past_its_length_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("grown");
    std::fs::write(&path, [1; 17]).unwrap();
    let file = std::fs::File::open(&path).unwrap();
    match whole(&file, &path, 16) {
        Err(Unread::Changed(at)) => assert_eq!(at, path),
        other => panic!("{other:?}"),
    }
    let file = std::fs::File::open(&path).unwrap();
    assert_eq!(whole(&file, &path, 17).unwrap(), vec![1; 17]);
}

/// A length that no buffer of this process can hold is a refusal of its own, whose way out names
/// the memory and not the permissions of the place.
/// Break: give it as a failure of the file system, and its way out names the permissions.
#[test]
fn a_length_that_the_memory_cannot_hold_is_no_room() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("long");
    std::fs::write(&path, [1; 4]).unwrap();
    let file = std::fs::File::open(&path).unwrap();
    let refused = whole(&file, &path, u64::MAX).unwrap_err();
    match &refused {
        Unread::NoRoom { path: at, length } => assert_eq!((at, *length), (&path, u64::MAX)),
        other => panic!("{other:?}"),
    }
    assert!(
        !refused.way_out().contains("permissions"),
        "{}",
        refused.way_out()
    );
}

/// Something that is not a directory where the directory of the zone belongs is said as such.
#[test]
fn a_file_where_a_directory_belongs_is_no_directory() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    std::fs::create_dir(root.join("zones")).unwrap();
    std::fs::write(root.join("zones/home-arpa"), b"x").unwrap();
    match read(&root, &zone("home-arpa")) {
        Err(Unread::NotDirectory(at)) => assert_eq!(at, root.join("zones/home-arpa")),
        other => panic!("{other:?}"),
    }
}

/// The words of each refusal and of its way out, which an operator reads.
#[test]
fn each_refusal_says_its_place_and_its_way_out() {
    let path = PathBuf::from("/state/zones/home-arpa/updates.jnl");
    let directory = PathBuf::from("/state/zones/home-arpa");
    let refusals = [
        Unread::Link(path.clone()),
        Unread::NotRegular(path.clone()),
        Unread::DirectoryLink(directory.clone()),
        Unread::NotDirectory(directory),
        Unread::Changed(path.clone()),
        Unread::NoRoom {
            path: path.clone(),
            length: 16,
        },
        Unread::Io {
            path,
            source: std::io::Error::other("no"),
        },
    ];
    let said = refusals.each_ref().map(|unread| unread.to_string());
    assert_eq!(
        said,
        [
            "/state/zones/home-arpa/updates.jnl is a symbolic link, which is not followed: a \
             journal is a file that this server writes in its place",
            "/state/zones/home-arpa/updates.jnl is not a regular file, such as a named pipe, a \
             socket or a device, so it is not read",
            "/state/zones/home-arpa is a symbolic link, which is not followed: it must be a \
             directory of the state root",
            "/state/zones/home-arpa is not a directory",
            "/state/zones/home-arpa/updates.jnl changed while it was read: it was replaced, or it \
             grew",
            "/state/zones/home-arpa/updates.jnl holds 16 bytes, more than this process can hold \
             in its memory",
            "/state/zones/home-arpa/updates.jnl cannot be read: no",
        ]
    );
    let journal = "Put the journal file itself in that place. Where what stands there is no \
                   journal of this node, move it away";
    let directory = "That place must be a directory of the state root: put the directory itself \
                     there";
    assert_eq!(
        refusals.each_ref().map(Unread::way_out),
        [
            journal,
            journal,
            directory,
            directory,
            "Make sure nothing writes that place",
            "Free memory for the server, or move the file away where it is no journal of this \
             node",
            "Run it as the user of the server, or fix the permissions of that place",
        ]
    );
}

/// The frozen zones of a state root with a pipe, a link or a socket at the journal of one zone, or a
/// file where the directory of that zone belongs, give that place as their error, at once, rather
/// than pass over a place that can hold a freeze. The control: with the place empty, the other zone
/// reads frozen at its serial. A name under `zones` that is no id of a zone is passed over.
/// Break: pass over a place that does not read, and the frozen zones leave it out.
#[test]
fn the_frozen_zones_refuse_a_place_that_cannot_be_read() {
    let dir = tempfile::tempdir().unwrap();
    let elsewhere = dir.path().join("elsewhere");
    frozen_journal(&elsewhere, "lab-arpa");
    for case in ["pipe", "link", "socket", "file"] {
        let root = dir.path().join(case);
        frozen_journal(&root, "home-arpa");
        std::fs::create_dir(root.join("zones/Not An Id")).unwrap();
        let path = match case {
            "file" => root.join("zones/lab-arpa"),
            _ => place(&root, "lab-arpa"),
        };
        let _socket = match case {
            "pipe" => {
                fifo(&path);
                None
            }
            "link" => {
                std::os::unix::fs::symlink(elsewhere.join("zones/lab-arpa/updates.jnl"), &path)
                    .unwrap();
                None
            }
            "socket" => Some(std::os::unix::net::UnixListener::bind(&path).unwrap()),
            _ => {
                std::fs::write(&path, b"x").unwrap();
                None
            }
        };
        let read_root = root.clone();
        let answer = within_deadline(move || frozen_zones(&read_root));
        match (case, answer) {
            ("pipe" | "socket", Err(Unread::NotRegular(at)))
            | ("link", Err(Unread::Link(at)))
            | ("file", Err(Unread::NotDirectory(at))) => {
                assert_eq!(at, path, "{case}");
            }
            (case, other) => panic!("{case}: {other:?}"),
        }
        std::fs::remove_file(&path).unwrap();
        let frozen = frozen_zones(&root).unwrap();
        assert_eq!(frozen.len(), 1, "{case}: {frozen:?}");
        let (id, FrozenJournal::Whole(freeze)) = &frozen[0] else {
            panic!("{case}: {frozen:?}");
        };
        assert_eq!(
            (id.as_str(), freeze.sequence, freeze.serial),
            ("home-arpa", 1, dns_proto::Serial::new(7)),
            "{case}"
        );
    }
}

/// A state root with no `zones` holds no frozen zone, and one with a file there is refused, since
/// every check of a journal meets that file.
/// Break: pass over a place that is no directory, and the file at `zones` holds no frozen zone.
#[test]
fn a_file_at_zones_is_refused_and_no_zones_holds_none() {
    let dir = tempfile::tempdir().unwrap();
    assert!(frozen_zones(dir.path()).unwrap().is_empty());
    std::fs::write(dir.path().join("zones"), b"x").unwrap();
    match frozen_zones(dir.path()) {
        Err(Unread::NotDirectory(at)) => assert_eq!(at, dir.path().join("zones")),
        other => panic!("{other:?}"),
    }
}

/// Put `case` at `path`: a named pipe, a link to `target`, or a socket, which stays bound while the
/// listener that comes back lives.
fn put(case: &str, path: &Path, target: &Path) -> Option<std::os::unix::net::UnixListener> {
    match case {
        "pipe" => {
            fifo(path);
            None
        }
        "link" => {
            std::os::unix::fs::symlink(target, path).unwrap();
            None
        }
        _ => Some(std::os::unix::net::UnixListener::bind(path).unwrap()),
    }
}

/// The writer of a journal, which the start opens to replay and append, refuses a pipe, a link and
/// a socket at the place, at once and with the words of the place and its way out, and the target
/// of the link is not read, though it is a journal of the zone. The control: the journal itself
/// opens, takes an append through the descriptor that it read, and reads it back.
/// Breaks run: open the writer by its path, and the pipe waits past the deadline; drop the look
/// before the open of the writer and the check of the kind of its descriptor, and the pipe waits
/// past the deadline; keep `O_NONBLOCK` on the writer, and the check of its flags fails.
#[test]
fn the_writer_refuses_a_pipe_a_link_and_a_socket_and_never_waits() {
    let dir = tempfile::tempdir().unwrap();
    let elsewhere = dir.path().join("elsewhere");
    frozen_journal(&elsewhere, "home-arpa");
    let target = elsewhere.join("zones/home-arpa/updates.jnl");
    let root = dir.path().join("state");
    let path = place(&root, "home-arpa");
    let zones = root.join("zones");
    for case in ["pipe", "link", "socket"] {
        let _socket = put(case, &path, &target);
        let at = zones.clone();
        let answer = within_deadline(move || Journal::open(&at, &zone("home-arpa")).map(drop));
        let refused = answer.unwrap_err();
        match (case, &refused) {
            (
                "pipe" | "socket",
                JournalFileError::Place {
                    unread: Unread::NotRegular(at),
                },
            )
            | (
                "link",
                JournalFileError::Place {
                    unread: Unread::Link(at),
                },
            ) => assert_eq!(at, &path, "{case}"),
            (case, other) => panic!("{case}: {other:?}"),
        }
        let JournalFileError::Place { unread } = &refused else {
            unreachable!();
        };
        assert_eq!(
            refused.to_string(),
            format!("{unread}. {}", unread.way_out()),
            "{case}"
        );
        let at = zones.clone();
        let held = within_deadline(move || open(&at, &zone("home-arpa")).map(drop));
        assert!(held.is_err(), "{case}: {held:?}");
        std::fs::remove_file(&path).unwrap();
    }
    std::fs::copy(&target, &path).unwrap();
    let (mut journal, outline) = Journal::open(&zones, &zone("home-arpa")).unwrap();
    assert_eq!(outline.sequence(), 1);
    let flags = rustix::fs::fcntl_getfl(&journal.file).unwrap();
    assert!(
        !flags.contains(rustix::fs::OFlags::NONBLOCK),
        "the writer keeps no flag of the held open: {flags:?}"
    );
    journal.append(&change(2)).unwrap();
    drop(journal);
    let (_, outline) = Journal::open(&zones, &zone("home-arpa")).unwrap();
    assert_eq!(outline.sequence(), 2, "the control: the append reads back");
}

/// The writer holds the directories as the read does: a link at the directory of the zone or at
/// `zones` is refused with the words of a directory, and so is a file where the directory of the
/// zone belongs; nothing at the place is a journal that is not there.
/// Breaks run: drop `O_NOFOLLOW` from the open of a directory, and the writer opens the journal
/// behind the link; open the writer by its path, and it does too.
#[test]
fn the_writer_follows_no_link_to_a_directory() {
    let dir = tempfile::tempdir().unwrap();
    let elsewhere = dir.path().join("elsewhere");
    frozen_journal(&elsewhere, "home-arpa");

    let root = dir.path().join("zone-link");
    std::fs::create_dir_all(root.join("zones")).unwrap();
    let linked = root.join("zones/home-arpa");
    std::os::unix::fs::symlink(elsewhere.join("zones/home-arpa"), &linked).unwrap();
    match open(&root.join("zones"), &zone("home-arpa")) {
        Err(Unread::DirectoryLink(at)) => assert_eq!(at, linked),
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        Journal::open(&root.join("zones"), &zone("home-arpa")),
        Err(JournalFileError::Place {
            unread: Unread::DirectoryLink(_)
        })
    ));

    let root = dir.path().join("zones-link");
    std::fs::create_dir_all(&root).unwrap();
    std::os::unix::fs::symlink(elsewhere.join("zones"), root.join("zones")).unwrap();
    match open(&root.join("zones"), &zone("home-arpa")) {
        Err(Unread::DirectoryLink(at)) => assert_eq!(at, root.join("zones")),
        other => panic!("{other:?}"),
    }

    let root = dir.path().join("file");
    std::fs::create_dir_all(root.join("zones")).unwrap();
    std::fs::write(root.join("zones/home-arpa"), b"x").unwrap();
    match open(&root.join("zones"), &zone("home-arpa")) {
        Err(Unread::NotDirectory(at)) => assert_eq!(at, root.join("zones/home-arpa")),
        other => panic!("{other:?}"),
    }

    let root = dir.path().join("empty");
    std::fs::create_dir_all(root.join("zones/home-arpa")).unwrap();
    assert!(
        open(&root.join("zones"), &zone("home-arpa"))
            .unwrap()
            .is_none()
    );
    assert!(matches!(
        Journal::open(&root.join("zones"), &zone("home-arpa")),
        Err(JournalFileError::Io { .. })
    ));
}

/// A journal swapped between the look and the open of the writer is refused as the read refuses
/// it: another regular file by its device and inode, a pipe by the kind of its descriptor, opened
/// with no wait, and a socket, which does not open, by a second look.
/// Breaks run: drop the check of the device and the inode, and the writer opens the other file;
/// drop the check of the kind of the descriptor of the writer, with the look or with `O_NONBLOCK`,
/// and the pipe is not refused as no regular file; give the open that fails as a failure of the
/// file system, and the socket is not refused as no regular file.
#[test]
fn a_journal_swapped_before_the_open_of_the_writer_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let path = place(&root, "home-arpa");
    std::fs::write(&path, b"journal").unwrap();
    let other = dir.path().join("other");
    std::fs::write(&other, b"another file").unwrap();
    for case in ["file", "pipe", "socket"] {
        let (swapped, from) = (path.clone(), other.clone());
        let aside = dir.path().join(format!("aside-{case}"));
        let zones = root.join("zones");
        let answer = within_deadline(move || {
            // The socket stays bound while the open runs.
            let bound = std::rc::Rc::new(std::cell::RefCell::new(None));
            let keep = std::rc::Rc::clone(&bound);
            let _hook = between_look_and_open(move || {
                std::fs::rename(&swapped, &aside).unwrap();
                match case {
                    "file" => std::fs::copy(&from, &swapped).map(|_| ()).unwrap(),
                    "pipe" => fifo(&swapped),
                    _ => {
                        *keep.borrow_mut() =
                            Some(std::os::unix::net::UnixListener::bind(&swapped).unwrap());
                    }
                }
            });
            let answer = open(&zones, &zone("home-arpa")).map(|held| held.map(|(_, bytes)| bytes));
            drop(bound);
            answer
        });
        match (case, answer) {
            ("file", Err(Unread::Changed(at)))
            | ("pipe" | "socket", Err(Unread::NotRegular(at))) => {
                assert_eq!(at, path, "{case}");
            }
            (case, other) => panic!("{case}: {other:?}"),
        }
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, b"journal").unwrap();
    }
    let (_, bytes) = open(&root.join("zones"), &zone("home-arpa"))
        .unwrap()
        .unwrap();
    assert_eq!(bytes, b"journal", "the control");
}

/// The held reader of a file of the directory of a zone, the journal or `updates.jnl.new`, refuses
/// a pipe, a link and a socket at the place, at once and in the words of the place, and does not
/// read the target of the link. The control: the regular file opens, syncs with its directory, and
/// reads whole; nothing at the place opens nothing.
/// Breaks run: open the file by its path, and the pipe waits past the deadline; take the name of
/// the journal for `Name::New`, and the control of the new journal reads the journal.
#[test]
fn the_reader_refuses_a_pipe_a_link_and_a_socket_at_either_name() {
    let dir = tempfile::tempdir().unwrap();
    let elsewhere = dir.path().join("elsewhere");
    frozen_journal(&elsewhere, "home-arpa");
    let target = elsewhere.join("zones/home-arpa/updates.jnl");
    let root = dir.path().join("state");
    let zones = root.join("zones");
    frozen_journal(&root, "home-arpa");
    let journal = std::fs::read(&target).unwrap();
    for (name, file) in [
        (super::Name::Journal, "updates.jnl"),
        (super::Name::New, "updates.jnl.new"),
    ] {
        let path = zones.join("home-arpa").join(file);
        let _ = std::fs::remove_file(&path);
        let at = zones.clone();
        let nothing = within_deadline(move || reader(&at, &zone("home-arpa"), name).map(|_| ()));
        assert!(matches!(nothing, Ok(())), "{name:?}: {nothing:?}");
        assert!(
            reader(&zones, &zone("home-arpa"), name).unwrap().is_none(),
            "{name:?}: nothing opens nothing"
        );
        for case in ["pipe", "link", "socket"] {
            let _socket = put(case, &path, &target);
            let at = zones.clone();
            let refused =
                within_deadline(move || reader(&at, &zone("home-arpa"), name).map(|_| ()))
                    .unwrap_err();
            match (case, &refused) {
                ("pipe" | "socket", Unread::NotRegular(at)) | ("link", Unread::Link(at)) => {
                    assert_eq!(at, &path, "{name:?} {case}");
                }
                (case, other) => panic!("{name:?} {case}: {other:?}"),
            }
            std::fs::remove_file(&path).unwrap();
        }
        std::fs::write(&path, &journal).unwrap();
        let held = reader(&zones, &zone("home-arpa"), name).unwrap().unwrap();
        assert_eq!(held.path(), path);
        held.sync().unwrap();
        let (_, bytes) = held.take().unwrap();
        assert_eq!(bytes, journal, "{name:?}: the control reads the file whole");
    }
}

/// The read-back of the copy of a cut opens `updates.jnl.new` held: a pipe, a link or a socket
/// swapped in after the write fails the cut in the words of the place, and the read-back does not
/// wait on the pipe. The control: with nothing swapped in, the cut writes its new journal, which
/// reads as the cut.
/// Break run: `read_back` opens the new journal by its path, and the pipe waits past the deadline.
#[test]
fn the_read_back_of_a_cut_refuses_a_place_swapped_in() {
    for case in ["pipe", "link", "socket", "control"] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("state");
        journal_of(&root, "home-arpa", 3);
        let zones = root.join("zones");
        let source = std::fs::read(zones.join("home-arpa/updates.jnl")).unwrap();
        let (old, _) = Header::read(&source).unwrap();
        let header = Header {
            id: new_id(),
            replacement: Some(zone::journal::Replacement::Cut {
                at: 2,
                from: old.id,
            }),
            ..old
        };
        let target = dir.path().join("a-journal");
        std::fs::write(&target, &source).unwrap();
        let new = zones.join("home-arpa/updates.jnl.new");
        let shown = new.clone();
        let id = header.id;
        let made = within_deadline(move || {
            let socket = std::rc::Rc::new(std::cell::RefCell::new(None));
            let held = std::rc::Rc::clone(&socket);
            if case != "control" {
                crate::journal::copy::AFTER_COPY.with(|hook| {
                    *hook.borrow_mut() = Some(Box::new(move |path: &Path| {
                        std::fs::remove_file(path).unwrap();
                        *held.borrow_mut() = put(case, path, &target);
                    }));
                });
            }
            let made = Journal::copy_new(&zones, &header, &source);
            drop(socket);
            made
        });
        if case == "control" {
            made.expect("the cut writes its new journal");
            let bytes = std::fs::read(&shown).unwrap();
            let reading = zone::journal::read(&bytes).unwrap();
            assert_eq!(reading.header.id, id, "the new journal holds the cut");
            assert_eq!(reading.transactions.len(), 2, "the frames up to the cut");
            continue;
        }
        let refused = made.unwrap_err();
        assert!(
            matches!(&refused, JournalFileError::Place { unread }
                if matches!(unread, Unread::NotRegular(at) | Unread::Link(at) if at == &shown)),
            "{case}: {refused:?}"
        );
    }
}
