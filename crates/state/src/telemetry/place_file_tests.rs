//! `telemetry.place`, the file (task 16a of `11-console-parity/04-logs-and-stats.md`): its one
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
        cleanup: None,
    }
}

fn with_cleanup() -> Recorded {
    Recorded {
        cleanup: Some(Cleanup {
            place: Place::new(Root::State, ID),
            identity: (2049, 2),
            boot: None,
        }),
        ..plain()
    }
}

/// Each shape reads back as itself, and its text is the one that the manual can quote. Break:
/// write the cleanup keys in another order than they read.
#[test]
fn each_shape_reads_back_as_itself() {
    for recorded in [
        plain(),
        with_cleanup(),
        Recorded {
            place: Place::new(Root::State, ID),
            identity: (0, u64::MAX),
            boot: None,
            cleanup: None,
        },
    ] {
        assert_eq!(parse(recorded.to_text().as_bytes()), Ok(recorded));
    }
    // The whole text, the header included: it is part of the one form of version 1, so a change
    // of its words makes every file of version 1 read as damage (review SR-A-013).
    assert_eq!(
        with_cleanup().to_text(),
        "# The place of the telemetry store of this state root (ADR-340). The server writes it at\n\
         # each start where it changes. Delete it only with the server stopped.\n\
         version = 1\nroot = \"runtime\"\nid = \"abababababababababababababababab\"\n\
         device = 64768\ninode = 1234567\nboot = \"12121212-1212-1212-1212-121212121212\"\n\
         cleanup_root = \"state\"\ncleanup_id = \"abababababababababababababababab\"\n\
         cleanup_device = 2049\ncleanup_inode = 2\ncleanup_boot = \"unknown\"\n\
         complete = true\n"
    );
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
/// a whole file, so a base record before its cleanup lines does not read either (review SR-P-008).
/// Break: make `complete` optional.
#[test]
fn every_prefix_of_a_text_is_damage() {
    for recorded in [plain(), with_cleanup()] {
        let text = recorded.to_text();
        for end in 0..text.len() {
            assert!(
                parse(&text.as_bytes()[..end]).is_err(),
                "a prefix of {end} octets read"
            );
        }
    }
}

/// A later version is named as one, whatever follows it. Break: read the version after the rest.
#[test]
fn a_later_version_is_named_as_one() {
    assert_eq!(
        parse(b"version = 2\nwhatever comes next\x00\xff"),
        Err(PlaceUnread::Version(2))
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
    Recorded {
        place: place(rng),
        identity: identity(rng),
        boot: boot(rng),
        cleanup: rng.random::<bool>().then(|| Cleanup {
            place: place(rng),
            identity: identity(rng),
            boot: boot(rng),
        }),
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
    let alphabet = b"#= \n\"0123456789abcdefversionrootidcleanup_devicinodcompletru";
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

/// The boot that a cleanup recorded guards a deletion: an equal identity in another boot, or in a
/// boot that is not known, deletes nothing (Zeus decision 672). Break: compare the identity alone.
#[test]
fn an_equal_identity_in_another_boot_deletes_nothing() {
    let cleanup = Cleanup {
        place: Place::new(Root::Runtime, ID),
        identity: (40, 7),
        boot: Some(BOOT),
    };
    assert!(cleanup.may_delete_in((40, 7), Some(BOOT)));
    assert!(!cleanup.may_delete_in((40, 7), Some(BootId::from_bytes([0x13; 16]))));
    assert!(!cleanup.may_delete_in((40, 7), None));
    assert!(!cleanup.may_delete_in((40, 8), Some(BOOT)));
    let unknown = Cleanup {
        boot: None,
        ..cleanup
    };
    assert!(!unknown.may_delete_in((40, 7), None));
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
