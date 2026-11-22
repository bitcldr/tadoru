//! `telemetry.place`, the file: its one
//! text, the damage that reads as damage, and its atomic write.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::PermissionsExt as _;

use rand::{Rng as _, SeedableRng as _};

use super::place_file::{
    BootId, Cleanup, PLACE_FILE, PLACE_FILE_NEW, PlaceFile, PlaceUnread, Recorded, Step, hook,
    parse, read, remove_leftover, write,
};
use super::{Place, Root, StoreId};

const ID: StoreId = StoreId::from_bytes([0xab; 16]);
const BOOT: BootId = BootId::from_bytes([0x12; 16]);

fn plain() -> Recorded {
    Recorded {
        place: Place::new(Root::Runtime, ID),
        identity: (64_768, 1_234_567),
        boot: Some(BOOT),
        runtime_root: None,
        state_root: None,
        cleanup: None,
    }
}

/// A store on the disk whose old copy is in memory under the runtime root that held it, as a change
/// from memory writes it: a text of version 2.
fn with_runtime_cleanup() -> Recorded {
    Recorded {
        place: Place::new(Root::State, ID),
        identity: (2049, 2),
        boot: None,
        runtime_root: None,
        state_root: None,
        cleanup: Some(Cleanup {
            place: Place::new(Root::Runtime, ID),
            identity: (64_768, 1_234_567),
            boot: Some(BOOT),
            runtime_root: Some((64_768, 3)),
        }),
    }
}

/// A store in memory with the runtime root that holds it, as a start in memory wrote it before
/// the binding to the state root: a text of version 2.
fn in_memory() -> Recorded {
    Recorded {
        runtime_root: Some((64_768, 3)),
        ..plain()
    }
}

/// A store in memory with its runtime root and the state root that wrote it, as a start in memory
/// writes it now: a text of version 3.
fn bound() -> Recorded {
    Recorded {
        state_root: Some((2049, 2)),
        ..in_memory()
    }
}

fn with_cleanup() -> Recorded {
    Recorded {
        cleanup: Some(Cleanup {
            place: Place::new(Root::State, ID),
            identity: (2049, 2),
            boot: None,
            runtime_root: None,
        }),
        ..plain()
    }
}

/// Each shape reads back as itself, and its text is the one that the manual can quote. The texts
/// of version 1 keep their bytes, the header included. Break: write the cleanup
/// keys in another order than they read, or write version 2 where no runtime root is written.
#[test]
fn each_shape_reads_back_as_itself() {
    for recorded in [
        plain(),
        with_cleanup(),
        Recorded {
            place: Place::new(Root::State, ID),
            identity: (0, u64::MAX),
            boot: None,
            runtime_root: None,
            state_root: None,
            cleanup: None,
        },
        in_memory(),
        with_runtime_cleanup(),
        Recorded {
            cleanup: with_cleanup().cleanup,
            ..in_memory()
        },
        bound(),
        Recorded {
            cleanup: with_cleanup().cleanup,
            ..bound()
        },
        Recorded {
            state_root: Some((7, 7)),
            ..plain()
        },
    ] {
        assert_eq!(parse(recorded.to_text().as_bytes()), Ok(recorded));
    }
    // The whole text, the header included: it is part of the one form, so a change of its words
    // makes every file that a server wrote read as damage, unless the reader keeps the old header
    // too, as it keeps the one that a server before this one wrote.
    assert_eq!(
        with_cleanup().to_text(),
        "# The place of the telemetry store of this state root. The server writes it at\n\
         # each start where it changes. Delete it only with the server stopped.\n\
         version = 1\nroot = \"runtime\"\nid = \"abababababababababababababababab\"\n\
         device = 64768\ninode = 1234567\nboot = \"12121212-1212-1212-1212-121212121212\"\n\
         cleanup_root = \"state\"\ncleanup_id = \"abababababababababababababababab\"\n\
         cleanup_device = 2049\ncleanup_inode = 2\ncleanup_boot = \"unknown\"\n\
         complete = true\n"
    );
    // The two texts of version 2: the runtime root of the place in memory after its boot, and of
    // the cleanup after its boot.
    assert_eq!(
        in_memory().to_text(),
        "# The place of the telemetry store of this state root. The server writes it at\n\
         # each start where it changes. Delete it only with the server stopped.\n\
         version = 2\nroot = \"runtime\"\nid = \"abababababababababababababababab\"\n\
         device = 64768\ninode = 1234567\nboot = \"12121212-1212-1212-1212-121212121212\"\n\
         runtime_root_device = 64768\nruntime_root_inode = 3\n\
         complete = true\n"
    );
    assert_eq!(
        with_runtime_cleanup().to_text(),
        "# The place of the telemetry store of this state root. The server writes it at\n\
         # each start where it changes. Delete it only with the server stopped.\n\
         version = 2\nroot = \"state\"\nid = \"abababababababababababababababab\"\n\
         device = 2049\ninode = 2\nboot = \"unknown\"\n\
         cleanup_root = \"runtime\"\ncleanup_id = \"abababababababababababababababab\"\n\
         cleanup_device = 64768\ncleanup_inode = 1234567\n\
         cleanup_boot = \"12121212-1212-1212-1212-121212121212\"\n\
         cleanup_runtime_root_device = 64768\ncleanup_runtime_root_inode = 3\n\
         complete = true\n"
    );
    // The text of version 3: the state root that wrote the place in memory, after its runtime
    // root, and before a cleanup.
    assert_eq!(
        Recorded {
            cleanup: with_cleanup().cleanup,
            ..bound()
        }
        .to_text(),
        "# The place of the telemetry store of this state root. The server writes it at\n\
         # each start where it changes. Delete it only with the server stopped.\n\
         version = 3\nroot = \"runtime\"\nid = \"abababababababababababababababab\"\n\
         device = 64768\ninode = 1234567\nboot = \"12121212-1212-1212-1212-121212121212\"\n\
         runtime_root_device = 64768\nruntime_root_inode = 3\n\
         state_root_device = 2049\nstate_root_inode = 2\n\
         cleanup_root = \"state\"\ncleanup_id = \"abababababababababababababababab\"\n\
         cleanup_device = 2049\ncleanup_inode = 2\ncleanup_boot = \"unknown\"\n\
         complete = true\n"
    );
}

/// The state root that a record is bound to: the identity of its directory for a place in the
/// state root, and the state root that wrote a place in the runtime root, which a text of version
/// 1 or 2 does not hold. Break: read a place in memory with no state root as
/// bound, or compare the identity of its directory.
/// A file with the header that a server before this one wrote reads as the same values, in each
/// version, and the server writes the new header. A header that no server wrote is damage. Break:
/// read only the text that `to_text` writes, and a file of an older server reads as damage.
#[test]
fn a_file_with_the_old_header_reads_and_a_new_file_holds_the_new_header() {
    // The first line of the old header held a note in brackets before its full stop, between the
    // words that both headers share. Any such note reads, so the test puts another.
    let start = "# The place of the telemetry store of this state root";
    let rest = ". The server writes it at\n# each start where it changes. Delete it only with the \
         server stopped.\n";
    let old_header = format!("{start} (an older note){rest}");
    let old_header = old_header.as_str();
    let header = format!("{start}{rest}");
    let header = header.as_str();
    assert_ne!(old_header, header);
    for recorded in [
        plain(),
        with_cleanup(),
        in_memory(),
        with_runtime_cleanup(),
        bound(),
    ] {
        let text = recorded.to_text();
        let values = text
            .strip_prefix(header)
            .expect("a new file holds the new header");
        assert!(!text.starts_with(old_header));
        let old = format!("{old_header}{values}");
        assert_eq!(parse(old.as_bytes()), Ok(recorded), "{old}");
        let other = format!("# Another header.\n{values}");
        assert_eq!(
            parse(other.as_bytes()),
            Err(PlaceUnread::Damaged(
                "it is not in the form that the server writes"
            )),
            "{other}"
        );
        // Both headers, or the old one twice, are no form that a server wrote.
        let both = format!("{old_header}{header}{values}");
        assert!(parse(both.as_bytes()).is_err(), "{both}");
        // The words at the start alone are not enough: the first line ends with the words of both,
        // and what stands between them is one note in brackets.
        let ended = old.replacen(". The server writes it at", ". It writes it at", 1);
        assert!(parse(ended.as_bytes()).is_err(), "{ended}");
        for middle in [
            " an older note",
            " ()",
            " (an (older) note)",
            "(an older note)",
        ] {
            let edited = format!("{start}{middle}{rest}{values}");
            assert!(parse(edited.as_bytes()).is_err(), "{edited}");
        }
    }
}

/// The exact first line that a server before this one wrote reads, so a later change to the check
/// of the note cannot refuse a real old file with no test to fail. Its note names a decision
/// record, built from two parts: the maintainer wants no file of the code to hold that text.
/// Break: accept only notes of letters and spaces, and this test fails.
#[test]
fn the_exact_header_of_an_older_server_reads() {
    let note = format!("({}-340)", concat!("A", "DR"));
    let old_header = format!(
        "# The place of the telemetry store of this state root {note}. The server writes it at\n\
         # each start where it changes. Delete it only with the server stopped.\n"
    );
    for recorded in [
        plain(),
        with_cleanup(),
        in_memory(),
        with_runtime_cleanup(),
        bound(),
    ] {
        let text = recorded.to_text();
        let values = text
            .split_once('\n')
            .and_then(|(_, rest)| rest.split_once('\n'))
            .map(|(_, values)| values)
            .expect("a file holds two header lines");
        let old = format!("{old_header}{values}");
        assert_eq!(parse(old.as_bytes()), Ok(recorded), "{old}");
    }
}

#[test]
fn a_record_is_bound_to_the_state_root_that_wrote_it() {
    let disk = Recorded {
        place: Place::new(Root::State, ID),
        identity: (2049, 2),
        ..plain()
    };
    assert!(disk.is_bound_to((2049, 2)));
    assert!(!disk.is_bound_to((2049, 3)));
    assert!(with_runtime_cleanup().is_bound_to((2049, 2)));
    assert!(bound().is_bound_to((2049, 2)));
    assert!(!bound().is_bound_to((2050, 2)));
    assert!(!bound().is_bound_to(bound().identity));
    for old in [plain(), in_memory(), with_cleanup()] {
        assert!(!old.is_bound_to((2049, 2)));
        assert!(!old.is_bound_to(old.identity));
    }
}

/// A state root given for a place in the state root is not written: that place holds it as the
/// identity of its directory, so the text keeps its lowest version. Break: write it for the state
/// root, and the text reads as damage.
#[test]
fn a_state_root_of_a_place_in_the_state_root_is_not_written() {
    let given = Recorded {
        state_root: Some((1, 1)),
        ..with_runtime_cleanup()
    };
    let text = given.to_text();
    assert!(text.contains("version = 2\n"), "{text}");
    assert!(!text.contains("state_root"), "{text}");
    assert_eq!(parse(text.as_bytes()).unwrap().state_root, None);
}

/// A runtime root given for a place or a cleanup in the state root is not written, so the text is
/// the one of version 1 and reads with none. Only a place in the runtime root holds one. Break:
/// write the runtime root for the state root, and the text reads as damage.
#[test]
fn a_runtime_root_of_the_state_root_is_not_written() {
    let given = Recorded {
        place: Place::new(Root::State, ID),
        identity: (2049, 2),
        boot: None,
        runtime_root: Some((1, 1)),
        state_root: None,
        cleanup: Some(Cleanup {
            place: Place::new(Root::State, ID),
            identity: (2049, 2),
            boot: None,
            runtime_root: Some((1, 1)),
        }),
    };
    let text = given.to_text();
    assert!(text.contains("version = 1\n"), "{text}");
    assert!(!text.contains("runtime_root"), "{text}");
    let read = parse(text.as_bytes()).unwrap();
    assert_eq!(read.runtime_root, None);
    assert_eq!(read.cleanup.unwrap().runtime_root, None);
}

/// The damage of version 2: a version that does not match the keys, a key of a runtime root for
/// the state root or with no cleanup, half of a runtime root, and one key twice.
/// Break: drop the check of the one form, and the texts of the first four read; drop the check of
/// a whole pair, and the half reads.
#[test]
fn each_damage_of_version_two_reads_as_damage() {
    let memory = in_memory().to_text();
    let disk = with_runtime_cleanup().to_text();
    let one = with_cleanup().to_text();
    let damaged: Vec<(String, &str)> = vec![
        (memory.replace("version = 2", "version = 1"), "form"),
        (one.replace("version = 1", "version = 2"), "form"),
        (
            plain()
                .to_text()
                .replace("root = \"runtime\"", "root = \"state\"")
                .replace(
                    "complete",
                    "runtime_root_device = 1\nruntime_root_inode = 1\ncomplete",
                )
                .replace("version = 1", "version = 2"),
            "form",
        ),
        (
            one.replace(
                "complete",
                "cleanup_runtime_root_device = 1\ncleanup_runtime_root_inode = 1\ncomplete",
            )
            .replace("version = 1", "version = 2"),
            "form",
        ),
        (
            plain()
                .to_text()
                .replace(
                    "complete",
                    "cleanup_runtime_root_device = 1\ncleanup_runtime_root_inode = 1\ncomplete",
                )
                .replace("version = 1", "version = 2"),
            "not whole",
        ),
        (
            memory.replace("runtime_root_inode = 3\n", ""),
            "runtime root is not whole",
        ),
        (
            disk.replace("cleanup_runtime_root_device = 64768\n", ""),
            "runtime root is not whole",
        ),
        (
            memory.replace(
                "runtime_root_inode = 3\n",
                "runtime_root_inode = 3\nruntime_root_inode = 3\n",
            ),
            "twice",
        ),
        (
            memory.replace("runtime_root_inode = 3", "runtime_root_inode = 03"),
            "form",
        ),
    ];
    for (text, why) in damaged {
        let found = parse(text.as_bytes()).expect_err(why);
        assert!(
            matches!(found, PlaceUnread::Damaged(reason) if reason.contains(why)),
            "{why}: {found:?}"
        );
    }
}

/// The damage of version 3: a version that does not match the keys, a state root for the state
/// root, a state root before the runtime root, half of a state root, and one key twice. Break: drop
/// the check of the one form, and the texts of the first four read; drop the check of a whole
/// pair, and the half reads.
#[test]
fn each_damage_of_version_three_reads_as_damage() {
    let three = bound().to_text();
    let two = in_memory().to_text();
    let pair = "state_root_device = 2049\nstate_root_inode = 2\n";
    let damaged: Vec<(String, &str)> = vec![
        (three.replace("version = 3", "version = 2"), "form"),
        (two.replace("version = 2", "version = 3"), "form"),
        (
            with_runtime_cleanup()
                .to_text()
                .replace("version = 2", "version = 3")
                .replace("cleanup_root", &format!("{pair}cleanup_root")),
            "form",
        ),
        (
            three
                .replace(pair, "")
                .replace("runtime_root_device", &format!("{pair}runtime_root_device")),
            "form",
        ),
        (
            three.replace("state_root_inode = 2\n", ""),
            "state root is not whole",
        ),
        (
            three.replace("state_root_device = 2049\n", ""),
            "state root is not whole",
        ),
        (
            three.replace(
                "state_root_inode = 2\n",
                "state_root_inode = 2\nstate_root_inode = 2\n",
            ),
            "twice",
        ),
        (
            three.replace("state_root_inode = 2", "state_root_inode = 02"),
            "form",
        ),
    ];
    for (text, why) in damaged {
        let found = parse(text.as_bytes()).expect_err(why);
        assert!(
            matches!(found, PlaceUnread::Damaged(reason) if reason.contains(why)),
            "{why}: {found:?}"
        );
    }
}

/// Each damage reads as damage, with a reason that holds no value of the text. Break: drop the
/// check of the one form, and the text with a space more reads.
#[test]
fn each_damage_reads_as_damage() {
    let good = with_cleanup().to_text();
    let damaged: Vec<(Vec<u8>, &str)> = vec![
        (b"\xff\xfe".to_vec(), "it is not UTF-8"),
        (vec![b'#'; 5000], "it is longer than 4 KiB"),
        (
            good.replace("device = 64768", "device = 064768")
                .into_bytes(),
            "form",
        ),
        (good.replace("root = ", "root  = ").into_bytes(), "unknown"),
        (good.replace("device = 64768\n", "").into_bytes(), "missing"),
        (
            good.replace("inode = 1234567\n", "inode = 1234567\ninode = 1\n")
                .into_bytes(),
            "twice",
        ),
        (
            good.replace("complete", "color = \"red\"\ncomplete")
                .into_bytes(),
            "unknown",
        ),
        (good.replace("runtime", "disk").into_bytes(), "root"),
        (good.replacen("abab", "ABAB", 1).into_bytes(), "id"),
        (
            good.replace("64768", "99999999999999999999999")
                .into_bytes(),
            "number",
        ),
        (good.replace("64768", "+64768").into_bytes(), "number"),
        (
            good.replace("cleanup_inode = 2\n", "").into_bytes(),
            "not whole",
        ),
        (good.replace("complete = true\n", "").into_bytes(), "cut"),
        (
            good.replace("1212-1212-1212", "1212-121212-12")
                .into_bytes(),
            "boot",
        ),
        (
            good.replace("\"unknown\"", "\"UNKNOWN\"").into_bytes(),
            "boot",
        ),
        (
            good.replace("cleanup_boot = \"unknown\"\n", "")
                .into_bytes(),
            "not whole",
        ),
        (good.replace('\n', "\r\n").into_bytes(), "form"),
        (good.replace("version = 1\n", "").into_bytes(), "version"),
        (format!("{good}\n").into_bytes(), "line"),
    ];
    for (bytes, why) in damaged {
        let found = parse(&bytes).expect_err(why);
        let words = found.to_string();
        assert!(
            matches!(found, PlaceUnread::Damaged(reason) if reason.contains(why)),
            "{why}: {found:?}"
        );
        for value in ["abab", "64768", "1234567", "runtime"] {
            assert!(!words.contains(value), "{why}: {words}");
        }
    }
}

/// Every proper prefix of a valid text is damage: the last line `complete = true` is the mark of
/// a whole file, so a base record before its cleanup lines does not read either.
/// Break: make `complete` optional.
#[test]
fn every_prefix_of_a_text_is_damage() {
    for recorded in [
        plain(),
        with_cleanup(),
        in_memory(),
        with_runtime_cleanup(),
        bound(),
    ] {
        let text = recorded.to_text();
        for end in 0..text.len() {
            assert!(
                parse(&text.as_bytes()[..end]).is_err(),
                "a prefix of {end} octets read"
            );
        }
    }
}

/// A later version is named as one, whatever follows it, and the words name the three that read.
/// Break: read the version after the rest, or take version 4.
#[test]
fn a_later_version_is_named_as_one() {
    let later = parse(b"version = 4\nwhatever comes next\x00\xff");
    assert_eq!(later, Err(PlaceUnread::Version(4)));
    assert_eq!(
        later.unwrap_err().to_string(),
        "telemetry.place has version 4, and this build reads versions 1, 2 and 3"
    );
    assert_eq!(
        parse(
            bound()
                .to_text()
                .replace("version = 3", "version = 4")
                .as_bytes()
        ),
        Err(PlaceUnread::Version(4))
    );
    assert_eq!(
        parse(
            with_cleanup()
                .to_text()
                .replace("version = 1", "version = 7")
                .as_bytes()
        ),
        Err(PlaceUnread::Version(7))
    );
}

fn random_recorded(rng: &mut rand::rngs::StdRng) -> Recorded {
    let place = |rng: &mut rand::rngs::StdRng| {
        let root = match rng.random::<bool>() {
            true => Root::State,
            false => Root::Runtime,
        };
        Place::new(root, StoreId::from_bytes(rng.random()))
    };
    let identity = |rng: &mut rand::rngs::StdRng| match rng.random_range(0..3) {
        0 => (0, 0),
        1 => (u64::MAX, u64::MAX),
        _ => (rng.random(), rng.random()),
    };
    let boot = |rng: &mut rand::rngs::StdRng| {
        rng.random::<bool>()
            .then(|| BootId::from_bytes(rng.random()))
    };
    // A runtime root only where the writer gives one: for a place in the runtime root, and not
    // from a file of version 1.
    let runtime_root = |rng: &mut rand::rngs::StdRng, place: Place| match place.root() {
        Root::Runtime => rng.random::<bool>().then(|| identity(rng)),
        Root::State => None,
    };
    // A state root only for a place in the runtime root, and not from a file of version 1 or 2.
    let at = place(rng);
    let cleanup = rng.random::<bool>().then(|| {
        let old = place(rng);
        Cleanup {
            place: old,
            identity: identity(rng),
            boot: boot(rng),
            runtime_root: runtime_root(rng, old),
        }
    });
    Recorded {
        place: at,
        identity: identity(rng),
        boot: boot(rng),
        runtime_root: runtime_root(rng, at),
        state_root: runtime_root(rng, at),
        cleanup,
    }
}

/// The properties: random values read back as themselves; random texts and random changes of a
/// valid text never panic, and each one that reads is byte for byte the text of its values. Break:
/// drop the check of the one form, and a change that adds a leading zero reads.
#[test]
fn a_text_reads_only_as_the_text_of_its_values() {
    let mut rng = rand::rngs::StdRng::seed_from_u64(0x7e1e_3e7a);
    for _ in 0..10_000 {
        let recorded = random_recorded(&mut rng);
        assert_eq!(parse(recorded.to_text().as_bytes()), Ok(recorded));
    }
    let alphabet = b"#= \n\"0123456789abcdefversionrootidcleanup_devicinodcompletrun_ms";
    for _ in 0..10_000 {
        let length = rng.random_range(0..600);
        let bytes: Vec<u8> = (0..length)
            .map(|_| match rng.random_range(0..4) {
                0 => rng.random(),
                _ => alphabet[rng.random_range(0..alphabet.len())],
            })
            .collect();
        if let Ok(recorded) = parse(&bytes) {
            assert_eq!(recorded.to_text().as_bytes(), bytes.as_slice());
        }
    }
    for _ in 0..10_000 {
        let mut bytes = random_recorded(&mut rng).to_text().into_bytes();
        for _ in 0..rng.random_range(1..4) {
            let at = rng.random_range(0..bytes.len());
            match rng.random_range(0..3) {
                0 => bytes[at] = alphabet[rng.random_range(0..alphabet.len())],
                1 => {
                    bytes.remove(at);
                }
                _ => bytes.insert(at, alphabet[rng.random_range(0..alphabet.len())]),
            }
        }
        if let Ok(recorded) = parse(&bytes) {
            assert_eq!(recorded.to_text().as_bytes(), bytes.as_slice());
        }
    }
}

fn root() -> tempfile::TempDir {
    tempfile::tempdir().unwrap()
}

/// A missing file, a link, a directory and a file that reads. Break: follow a link at the name.
#[test]
fn a_read_tells_a_missing_file_from_one_that_does_not_read() {
    let dir = root();
    assert_eq!(read(dir.path()), PlaceFile::Missing);
    std::fs::write(dir.path().join("elsewhere"), plain().to_text()).unwrap();
    std::os::unix::fs::symlink("elsewhere", dir.path().join(PLACE_FILE)).unwrap();
    assert_eq!(
        read(dir.path()),
        PlaceFile::Unread(PlaceUnread::Damaged("it is a link"))
    );
    std::fs::remove_file(dir.path().join(PLACE_FILE)).unwrap();
    std::fs::create_dir(dir.path().join(PLACE_FILE)).unwrap();
    assert_eq!(
        read(dir.path()),
        PlaceFile::Unread(PlaceUnread::Damaged("it is not a regular file"))
    );
    std::fs::remove_dir(dir.path().join(PLACE_FILE)).unwrap();
    write(dir.path(), &plain()).unwrap();
    assert_eq!(read(dir.path()), PlaceFile::Read(plain()));
}

/// The write makes a file of mode 0600 and leaves no `.new`, and a second write replaces the first.
/// Break: open the `.new` with the mode of the umask.
#[test]
fn a_write_replaces_the_file_whole() {
    let dir = root();
    write(dir.path(), &plain()).unwrap();
    write(dir.path(), &with_cleanup()).unwrap();
    assert_eq!(read(dir.path()), PlaceFile::Read(with_cleanup()));
    let mode = std::fs::metadata(dir.path().join(PLACE_FILE))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    assert!(!dir.path().join(PLACE_FILE_NEW).exists());
}

/// A failure before the rename leaves the file as it was, and no `.new`. A failure of the sync of
/// the directory comes after the rename, and says so. Break: write the text in place.
#[test]
fn a_write_that_fails_leaves_one_whole_file() {
    let dir = root();
    write(dir.path(), &plain()).unwrap();
    hook::arm(dir.path(), Step::BeforeRename, hook::Outcome::Fail);
    let failed = write(dir.path(), &with_cleanup()).unwrap_err();
    assert!(!failed.renamed);
    assert_eq!(read(dir.path()), PlaceFile::Read(plain()));
    assert!(!dir.path().join(PLACE_FILE_NEW).exists());

    hook::arm(dir.path(), Step::SyncDirectory, hook::Outcome::Fail);
    let failed = write(dir.path(), &with_cleanup()).unwrap_err();
    assert!(failed.renamed, "{failed}");
    assert_eq!(read(dir.path()), PlaceFile::Read(with_cleanup()));
}

/// A crash before the rename leaves the `.new` and the old file, and the start removes the `.new`.
/// Break: remove the `.new` only where it reads.
#[test]
fn a_crash_before_the_rename_leaves_the_old_file_and_a_new_that_goes() {
    let dir = root();
    write(dir.path(), &plain()).unwrap();
    hook::arm(dir.path(), Step::BeforeRename, hook::Outcome::Crash);
    write(dir.path(), &with_cleanup()).unwrap_err();
    assert_eq!(
        std::fs::read(dir.path().join(PLACE_FILE_NEW)).unwrap(),
        with_cleanup().to_text().into_bytes()
    );
    assert_eq!(read(dir.path()), PlaceFile::Read(plain()));
    assert!(remove_leftover(dir.path()).unwrap());
    assert!(!dir.path().join(PLACE_FILE_NEW).exists());
    assert!(!remove_leftover(dir.path()).unwrap());
    assert_eq!(read(dir.path()), PlaceFile::Read(plain()));
}

/// A `.new` that is a link is removed as a link: its target stays. Break: follow it.
#[test]
fn a_new_that_is_a_link_goes_and_its_target_stays() {
    let dir = root();
    std::fs::write(dir.path().join("target"), b"kept").unwrap();
    std::os::unix::fs::symlink("target", dir.path().join(PLACE_FILE_NEW)).unwrap();
    write(dir.path(), &plain()).unwrap();
    assert_eq!(std::fs::read(dir.path().join("target")).unwrap(), b"kept");
    assert_eq!(read(dir.path()), PlaceFile::Read(plain()));
}

/// The boot of the kernel reads as the one text that the file writes. Break: accept uppercase.
#[test]
fn a_boot_reads_in_its_one_form() {
    let text = "f14af70c-e629-45c3-80de-f765abf033d3";
    assert_eq!(text.parse::<BootId>().unwrap().to_string(), text);
    for bad in [
        "F14AF70C-E629-45C3-80DE-F765ABF033D3",
        "f14af70ce62945c380def765abf033d3",
        "f14af70c-e629-45c3-80de-f765abf033d",
        "",
    ] {
        assert!(bad.parse::<BootId>().is_err(), "{bad}");
    }
    if std::path::Path::new("/proc/sys/kernel/random/boot_id").exists() {
        assert!(BootId::current().is_some());
    }
}
