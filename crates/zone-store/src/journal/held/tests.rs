#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::time::Duration;

use super::*;
use crate::journal::{FrozenJournal, Header, Journal, Transaction, frozen_zones, new_id};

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

/// A journal of `id` under `root` that ends in a freeze at serial 7.
fn frozen_journal(root: &Path, id: &str) {
    std::fs::create_dir_all(root).unwrap();
    let zones = root.join("zones");
    let header = Header {
        zone: zone(id),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    let mut journal = Journal::create(&zones, &header).unwrap();
    journal
        .append(&Transaction::freeze(
            1,
            dns_proto::Serial::new(7),
            1_791_374_400,
            [5; 16],
        ))
        .unwrap();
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

/// A named pipe at the place is refused at once, with its words, and no read waits for its writer.
/// The control: a regular file at the same place reads.
/// Break: drop `O_NONBLOCK`, and the read waits past the deadline; drop the check of the kind of
/// the descriptor, and the pipe reads as an empty journal.
#[test]
fn a_named_pipe_at_the_place_is_refused_and_never_waited_on() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let path = place(&root, "home-arpa");
    fifo(&path);
    let read_root = root.clone();
    let answer = within_deadline(move || read(&read_root, &zone("home-arpa")));
    match answer {
        Err(Unread::NotRegular(at)) => assert_eq!(at, path),
        other => panic!("{other:?}"),
    }
    std::fs::remove_file(&path).unwrap();
    std::fs::write(&path, b"journal").unwrap();
    assert_eq!(
        read(&root, &zone("home-arpa")).unwrap().as_deref(),
        Some(&b"journal"[..])
    );
}

/// A link at the place, at the directory of the zone or at `zones` is refused, and the file it
/// points at is not read, though it is a journal that reads. The control: the same file at the
/// place reads.
/// Break: drop `O_NOFOLLOW` from the open of the journal, or from the open of a directory, and the
/// read takes the file that the link points at.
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
        Err(Unread::Link(at)) => assert_eq!(at, linked),
        other => panic!("{other:?}"),
    }

    let root = dir.path().join("zones-link");
    std::fs::create_dir_all(&root).unwrap();
    std::os::unix::fs::symlink(elsewhere.join("zones"), root.join("zones")).unwrap();
    match read(&root, &zone("home-arpa")) {
        Err(Unread::Link(at)) => assert_eq!(at, root.join("zones")),
        other => panic!("{other:?}"),
    }
    match zones(&root) {
        Err(Unread::Link(at)) => assert_eq!(at, root.join("zones")),
        other => panic!("{other:?}"),
    }
}

/// A file of more than [`LONGEST`] octets is refused by its length, before a read: the file is
/// sparse, so a read of it would take a gibibyte of memory. A file of exactly the bound reads, and
/// one past it is refused, under a bound of 16 octets.
/// Breaks run: drop the check of the length of the descriptor alone, and the test still passes, as
/// the bound of the read refuses the file once it has read a gibibyte; drop both, and the sparse
/// file and the file of 17 octets read.
#[test]
fn a_file_past_the_bound_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let path = place(&root, "home-arpa");
    let file = std::fs::File::create(&path).unwrap();
    file.set_len(1_073_741_825).unwrap();
    drop(file);
    let read_root = root.clone();
    match within_deadline(move || read(&read_root, &zone("home-arpa"))) {
        Err(Unread::TooLarge { path: at, longest }) => {
            assert_eq!((at, longest), (path.clone(), 1_073_741_824));
        }
        other => panic!("{other:?}"),
    }
    std::fs::write(&path, [7; 16]).unwrap();
    assert_eq!(
        read_within(&root, &zone("home-arpa"), 16).unwrap(),
        Some(vec![7; 16])
    );
    std::fs::write(&path, [7; 17]).unwrap();
    match read_within(&root, &zone("home-arpa"), 16) {
        Err(Unread::TooLarge { longest: 16, .. }) => {}
        other => panic!("{other:?}"),
    }
}

/// The bound of the read itself holds a file that grew after its length was looked at: one octet
/// past the bound is read, and refused.
/// Break: read with no `take`, and the 17 octets read.
#[test]
fn the_read_holds_its_bound_past_the_length_it_was_given() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("grown");
    std::fs::write(&path, [1; 17]).unwrap();
    let file = std::fs::File::open(&path).unwrap();
    match bounded(file, &path, 16) {
        Err(Unread::TooLarge { path: at, longest }) => {
            assert_eq!((at, longest), (path.clone(), 16))
        }
        other => panic!("{other:?}"),
    }
    let file = std::fs::File::open(&path).unwrap();
    assert_eq!(bounded(file, &path, 17).unwrap(), vec![1; 17]);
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

/// The words of each refusal, which an operator reads.
#[test]
fn each_refusal_says_its_place_in_its_words() {
    let path = PathBuf::from("/state/zones/home-arpa/updates.jnl");
    let said = [
        Unread::Link(path.clone()),
        Unread::NotDirectory(PathBuf::from("/state/zones/home-arpa")),
        Unread::NotRegular(path.clone()),
        Unread::TooLarge {
            path: path.clone(),
            longest: 16,
        },
        Unread::Io {
            path,
            source: std::io::Error::other("no"),
        },
    ]
    .map(|unread| unread.to_string());
    assert_eq!(
        said,
        [
            "/state/zones/home-arpa/updates.jnl is a symbolic link, which is not followed: a \
             journal is a file that this server writes in its place",
            "/state/zones/home-arpa is not a directory",
            "/state/zones/home-arpa/updates.jnl is not a regular file, such as a named pipe, a \
             socket or a device, so it is not read",
            "/state/zones/home-arpa/updates.jnl holds more than 16 bytes, the most that is read \
             of a journal",
            "/state/zones/home-arpa/updates.jnl cannot be read: no",
        ]
    );
}

/// The frozen zones of a state root with a pipe, a link or a file past the bound at the journal of
/// one zone give that place as their error, at once, rather than pass over a place that can hold a
/// freeze. The control: with the place empty, the other zone reads frozen at its serial. An entry
/// under `zones` that is not a directory, and a name that is no id of a zone, are passed over.
/// Break: pass over a place that does not read, and the frozen zones leave it out.
#[test]
fn the_frozen_zones_refuse_a_place_that_cannot_be_read() {
    let dir = tempfile::tempdir().unwrap();
    let elsewhere = dir.path().join("elsewhere");
    frozen_journal(&elsewhere, "lab-arpa");
    for case in ["pipe", "link", "past the bound"] {
        let root = dir.path().join(case.replace(' ', "-"));
        frozen_journal(&root, "home-arpa");
        std::fs::write(root.join("zones/a-file"), b"x").unwrap();
        std::fs::create_dir(root.join("zones/Not An Id")).unwrap();
        let path = place(&root, "lab-arpa");
        match case {
            "pipe" => fifo(&path),
            "link" => {
                std::os::unix::fs::symlink(elsewhere.join("zones/lab-arpa/updates.jnl"), &path)
                    .unwrap();
            }
            _ => std::fs::File::create(&path)
                .unwrap()
                .set_len(1_073_741_825)
                .unwrap(),
        }
        let read_root = root.clone();
        let answer = within_deadline(move || frozen_zones(&read_root));
        match (case, answer) {
            ("pipe", Err(Unread::NotRegular(at)))
            | ("link", Err(Unread::Link(at)))
            | ("past the bound", Err(Unread::TooLarge { path: at, .. })) => {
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

/// A state root with no `zones`, or with a file there, holds no frozen zone.
#[test]
fn no_directory_of_zones_holds_no_frozen_zone() {
    let dir = tempfile::tempdir().unwrap();
    assert!(frozen_zones(dir.path()).unwrap().is_empty());
    std::fs::write(dir.path().join("zones"), b"x").unwrap();
    assert!(frozen_zones(dir.path()).unwrap().is_empty());
}
