#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::judge::Judged;
use super::*;

/// Only a store listed whole is empty. An entry named like a revision, of any kind, counts.
/// A store that is not there, a link to nothing, and a store that cannot be listed are errors.
#[test]
fn holds_revision_takes_only_a_store_listed_whole_as_empty() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join(DIRECTORY);
    let generations = Generations::new(dir.path());
    assert!(generations.holds_revision().is_err());
    std::fs::create_dir_all(&store).unwrap();
    assert!(!generations.holds_revision().unwrap());
    std::fs::write(store.join("5"), b"").unwrap();
    assert!(generations.holds_revision().unwrap());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o300)).unwrap();
        // Running as root lists it anyway, and then this case proves nothing.
        if std::fs::read_dir(&store).is_err() {
            assert!(generations.holds_revision().is_err());
        }
        std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::remove_dir_all(&store).unwrap();
        std::os::unix::fs::symlink(dir.path().join("nowhere"), &store).unwrap();
        assert!(generations.holds_revision().is_err());
    }
}

/// A generation with the marks of its journals reads back with them, and one written before
/// journals existed reads with none.
#[test]
fn a_generation_keeps_its_marks() {
    let mark = JournalMark {
        journal: [1; 16],
        sequence: 3,
        checksum: [2; 32],
    };
    let generation = ConfigGeneration {
        revision: Revision::new(2),
        parent_revision: Some(Revision::new(1)),
        manifest: Vec::new(),
        deletions: Vec::new(),
        journals: vec![ZoneMarks {
            zone: "home-arpa".into(),
            base: mark,
            head: JournalMark {
                sequence: 5,
                ..mark
            },
        }],
        unmarked: vec!["lab".into()],
        thaws: Vec::new(),
        moves: Vec::new(),
        catalogs: Default::default(),
        nonce: None,
    };
    let bytes = generation.to_bytes().unwrap();
    assert_eq!(ConfigGeneration::from_bytes(&bytes).unwrap(), generation);
    let older = "revision = 1\nmanifest = []\ndeletions = []\n";
    let read = ConfigGeneration::from_bytes(older.as_bytes()).unwrap();
    assert!(read.journals.is_empty() && read.unmarked.is_empty());
}

/// The record of a generation with the marks of a journal, as the ledger stores it, is this
/// TOML: the keys, the nesting of each mark under its zone, and each id and checksum as a list
/// of octets. The stored bytes are compared as TOML values, so the order of the keys that the
/// writer picks does not matter, and a renamed, moved or retyped key does. A record that an
/// older build wrote in this form reads back as the same generation. Breaks: a field of a mark
/// renamed; an id stored as a string.
#[test]
fn the_stored_record_of_marks_is_this_toml() {
    let generation = ConfigGeneration {
        revision: Revision::new(2),
        parent_revision: Some(Revision::new(1)),
        manifest: Vec::new(),
        deletions: Vec::new(),
        journals: vec![ZoneMarks {
            zone: "home-arpa".into(),
            base: JournalMark {
                journal: [1; 16],
                sequence: 3,
                checksum: [2; 32],
            },
            head: JournalMark {
                journal: [3; 16],
                sequence: 5,
                checksum: [4; 32],
            },
        }],
        unmarked: vec!["lab".into()],
        thaws: Vec::new(),
        moves: Vec::new(),
        catalogs: Default::default(),
        nonce: None,
    };
    let fixture = "revision = 2\n\
                       parent_revision = 1\n\
                       manifest = []\n\
                       deletions = []\n\
                       unmarked = [\"lab\"]\n\
                       \n\
                       [[journals]]\n\
                       zone = \"home-arpa\"\n\
                       \n\
                       [journals.base]\n\
                       journal = [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]\n\
                       sequence = 3\n\
                       checksum = [2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2]\n\
                       \n\
                       [journals.head]\n\
                       journal = [3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3]\n\
                       sequence = 5\n\
                       checksum = [4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4]\n";
    let stored = String::from_utf8(generation.to_bytes().unwrap()).unwrap();
    let value = |text: &str| text.parse::<toml::Table>().unwrap();
    assert_eq!(value(&stored), value(fixture), "{stored}");
    assert_eq!(
        ConfigGeneration::from_bytes(fixture.as_bytes()).unwrap(),
        generation
    );
}

/// An id of a journal of 15 or 17 octets, and a checksum of 31 or 33, does not read, so a
/// mark never takes a part of a longer list, which a fixed array of serde would keep. Break:
/// the reader of the length dropped from a field of the mark.
#[test]
fn a_mark_of_the_wrong_length_does_not_read() {
    let mark = JournalMark {
        journal: [7; 16],
        sequence: 1,
        checksum: [8; 32],
    };
    let generation = ConfigGeneration {
        revision: Revision::new(2),
        parent_revision: Some(Revision::new(1)),
        manifest: Vec::new(),
        deletions: Vec::new(),
        journals: vec![ZoneMarks {
            zone: "home-arpa".into(),
            base: mark,
            head: mark,
        }],
        unmarked: Vec::new(),
        thaws: Vec::new(),
        moves: Vec::new(),
        catalogs: Default::default(),
        nonce: None,
    };
    let text = String::from_utf8(generation.to_bytes().unwrap()).unwrap();
    assert!(ConfigGeneration::from_bytes(text.as_bytes()).is_ok());
    for (octet, length, wrong) in [("7", 16, 15), ("7", 16, 17), ("8", 32, 31), ("8", 32, 33)] {
        let other = text.replace(
            &vec![octet; length].join(", "),
            &vec![octet; wrong].join(", "),
        );
        assert_ne!(other, text, "the test rewrote no field");
        assert!(
            ConfigGeneration::from_bytes(other.as_bytes()).is_err(),
            "{wrong} octets read"
        );
    }
}

/// A generation with the thaws it commits reads back with them, and one written before thaws
/// existed reads with none. A generation with none writes no key for them.
#[test]
fn a_generation_keeps_its_thaws() {
    let thaw = ThawRecord {
        zone: "home-arpa".into(),
        sequence: 4,
        serial_before: Serial::new(7),
        serial_after: Serial::new(9),
        time: 1_700_000_000,
        command: [3; 16],
        bumped_from: None,
    };
    let generation = ConfigGeneration {
        revision: Revision::new(2),
        parent_revision: Some(Revision::new(1)),
        manifest: Vec::new(),
        deletions: Vec::new(),
        journals: Vec::new(),
        unmarked: Vec::new(),
        thaws: vec![thaw],
        moves: Vec::new(),
        catalogs: Default::default(),
        nonce: None,
    };
    let bytes = generation.to_bytes().unwrap();
    assert_eq!(ConfigGeneration::from_bytes(&bytes).unwrap(), generation);
    let older = "revision = 1\nmanifest = []\ndeletions = []\n";
    assert!(
        ConfigGeneration::from_bytes(older.as_bytes())
            .unwrap()
            .thaws
            .is_empty()
    );
    let none = ConfigGeneration {
        thaws: Vec::new(),
        ..generation
    };
    let text = String::from_utf8(none.to_bytes().unwrap()).unwrap();
    assert!(!text.contains("thaws"), "{text}");
}

/// The serials of a thaw and of a move are plain numbers in the stored text, as they were
/// before serials had a type, across the whole range of `u32`. Text written by hand in that
/// form reads back to the same serials, and a serial past the range does not read.
#[test]
fn the_serials_of_a_generation_are_plain_numbers() {
    let generation = ConfigGeneration {
        revision: Revision::new(2),
        parent_revision: Some(Revision::new(1)),
        manifest: Vec::new(),
        deletions: Vec::new(),
        journals: Vec::new(),
        unmarked: Vec::new(),
        thaws: vec![ThawRecord {
            zone: "home-arpa".into(),
            sequence: 4,
            serial_before: Serial::new(0),
            serial_after: Serial::new(4_294_967_295),
            time: 1_700_000_000,
            command: [3; 16],
            bumped_from: None,
        }],
        moves: vec![MoveRecord {
            zone: "lab-test".into(),
            serial_before: Serial::new(2_147_483_648),
            serial_after: Serial::new(7),
            replaced: [5; 32],
        }],
        catalogs: Default::default(),
        nonce: None,
    };
    let text = String::from_utf8(generation.to_bytes().unwrap()).unwrap();
    for line in [
        "serial_before = 0\n",
        "serial_after = 4294967295\n",
        "serial_before = 2147483648\n",
        "serial_after = 7\n",
    ] {
        assert!(text.contains(line), "{line:?} in {text}");
    }
    let by_hand = text
        .replace("serial_after = 4294967295\n", "serial_after = 12\n")
        .replace("serial_before = 2147483648\n", "serial_before = 1\n");
    let read = ConfigGeneration::from_bytes(by_hand.as_bytes()).unwrap();
    assert_eq!(
        (read.thaws[0].serial_before, read.thaws[0].serial_after),
        (Serial::new(0), Serial::new(12))
    );
    assert_eq!(
        (read.moves[0].serial_before, read.moves[0].serial_after),
        (Serial::new(1), Serial::new(7))
    );
    for past in ["serial_after = 4294967296\n", "serial_after = -1\n"] {
        let wrong = text.replace("serial_after = 4294967295\n", past);
        assert!(
            ConfigGeneration::from_bytes(wrong.as_bytes()).is_err(),
            "{past}"
        );
    }
}

/// A generation with the serials that it moved reads back with them, one written before the
/// witness reads with none, and a digest of the replaced text that is not 32 octets does not
/// read, a longer one included, which a fixed array of serde would cut short.
#[test]
fn a_generation_keeps_its_moves() {
    let generation = ConfigGeneration {
        revision: Revision::new(2),
        parent_revision: Some(Revision::new(1)),
        manifest: Vec::new(),
        deletions: Vec::new(),
        journals: Vec::new(),
        unmarked: Vec::new(),
        thaws: Vec::new(),
        moves: vec![MoveRecord {
            zone: "home-arpa".into(),
            serial_before: Serial::new(7),
            serial_after: Serial::new(8),
            replaced: [5; 32],
        }],
        catalogs: Default::default(),
        nonce: None,
    };
    let bytes = generation.to_bytes().unwrap();
    assert_eq!(ConfigGeneration::from_bytes(&bytes).unwrap(), generation);
    let older = "revision = 1\nmanifest = []\ndeletions = []\n";
    assert!(
        ConfigGeneration::from_bytes(older.as_bytes())
            .unwrap()
            .moves
            .is_empty()
    );
    let text = String::from_utf8(bytes).unwrap();
    for octets in [31, 33] {
        let list = vec!["5"; octets].join(", ");
        let other = text.replace(&vec!["5"; 32].join(", "), &list);
        assert_ne!(other, text, "the test rewrote the digest");
        assert!(
            ConfigGeneration::from_bytes(other.as_bytes()).is_err(),
            "{octets} octets"
        );
    }
}

/// For many thaws, the record makes again the transaction that a journal reads back, with
/// the checksum of its mark, and a record that differs in any field has another mark. So a
/// mark of a thaw names one transaction, which the start can append again from the record.
#[test]
fn the_mark_of_a_thaw_names_its_transaction_alone() {
    // A small generator of its own, so each run tries the same cases.
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let edges = [0, 1, u64::from(u32::MAX), u64::MAX / 2, u64::MAX - 1];
    for case in 0..400_u64 {
        let wide = |value: u64| {
            edges
                .get(usize::try_from(value % 8).unwrap_or(0))
                .copied()
                .unwrap_or(value)
        };
        let sequence = wide(next()).clamp(1, u64::MAX / 2);
        let thaw = ThawRecord {
            zone: "home-arpa".into(),
            sequence,
            serial_before: Serial::new(u32::try_from(next() >> 32).unwrap_or(0)),
            serial_after: Serial::new(u32::try_from(next() >> 32).unwrap_or(0)),
            time: wide(next()),
            command: u128::from(next()).to_be_bytes(),
            bumped_from: None,
        };
        // An id of zeros names no journal.
        let journal = [u8::try_from(case % 251 + 1).unwrap_or(1); 16];
        let mark = thaw.mark(journal).unwrap();
        assert_eq!((mark.journal, mark.sequence), (journal, sequence));

        let mut bytes = Vec::new();
        zone::journal::Header {
            zone: zone::ZoneId::new("home-arpa").unwrap(),
            id: zone::journal::JournalId::new(journal),
            base: sequence - 1,
            base_checksum: [0; 32],
            replacement: None,
        }
        .write(&mut bytes);
        thaw.transaction().write(&mut bytes).unwrap();
        let reading = zone::journal::read(&bytes).unwrap();
        assert_eq!(
            reading.transactions,
            [(thaw.transaction(), mark.checksum)],
            "case {case}"
        );
        assert_eq!(reading.transactions[0].0.kind, zone::journal::Kind::Thaw);

        let others = [
            ThawRecord {
                sequence: sequence + 1,
                ..thaw.clone()
            },
            ThawRecord {
                serial_before: thaw.serial_before.plus(1),
                ..thaw.clone()
            },
            ThawRecord {
                serial_after: thaw.serial_after.plus(1),
                ..thaw.clone()
            },
            ThawRecord {
                time: thaw.time.wrapping_add(1),
                ..thaw.clone()
            },
            ThawRecord {
                command: {
                    let mut command = thaw.command;
                    command[15] ^= 1;
                    command
                },
                ..thaw.clone()
            },
        ];
        for other in others {
            assert_ne!(
                other.mark(journal).unwrap().checksum,
                mark.checksum,
                "case {case}: {other:?}"
            );
        }
    }
}

fn store() -> (tempfile::TempDir, Generations) {
    let dir = tempfile::tempdir().unwrap();
    let store = Generations::new(dir.path());
    store.prepare(Ownership::Owner).unwrap();
    (dir, store)
}

fn files(marker: &str) -> FileSet {
    let mut set = FileSet::new();
    set.insert(
        PathBuf::from("node.toml"),
        (format!("# {marker}\n").into_bytes(), Scope::Local),
    );
    set.insert(
        PathBuf::from("server.toml"),
        (format!("# {marker} shared\n").into_bytes(), Scope::Shared),
    );
    set
}

/// Stage and activate `count` revisions, returning what each was recorded
/// as holding, which is what the ledger will hold later.
fn make(store: &Generations, count: u64) -> Vec<ConfigGeneration> {
    let mut made = Vec::new();
    for revision in 1..=count {
        let parent = (revision > 1).then_some(revision - 1);
        let staged = store
            .stage(
                Revision::new(revision),
                parent.map(Revision::new),
                &files(&revision.to_string()),
                Vec::new(),
            )
            .unwrap();
        made.push(staged.generation().clone());
        store.activate(staged).unwrap();
    }
    made
}

/// The master file of a zone, beside the two files of [`files`] and a small file that never
/// changes.
fn with_zone(marker: &str, zone: &[u8]) -> FileSet {
    let mut set = files(marker);
    set.insert(PathBuf::from(ZONE), (zone.to_vec(), Scope::Shared));
    set.insert(
        PathBuf::from("blocking.toml"),
        (b"# the same in every revision\n".to_vec(), Scope::Shared),
    );
    set
}

const ZONE: &str = "zones/home-arpa/records.zone";

/// The text of a master file, for the tests of the link. Any size links.
fn zone_text() -> Vec<u8> {
    b"; a zone of the test\n".repeat(64)
}

/// The inode of a file, and how many names it has.
#[cfg(unix)]
fn inode(path: &Path) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt as _;
    let metadata = std::fs::symlink_metadata(path).unwrap();
    (metadata.ino(), metadata.nlink())
}

/// Stage revision `revision` of `set` on top of `parent`, and activate it.
fn staged(store: &Generations, revision: u64, parent: Option<u64>, set: &FileSet) {
    let staged = store
        .stage(
            Revision::new(revision),
            parent.map(Revision::new),
            set,
            Vec::new(),
        )
        .unwrap();
    store.activate(staged).unwrap();
}

/// Whether a store links nothing here, by design: its directory gives each file an ACL. Said on
/// standard error, so a test that stops for it is not silent.
fn links_nothing(store: &Generations) -> bool {
    links_nothing_at(store, ZONE)
}

/// [`links_nothing`], read from the file at `path` of revision 1.
fn links_nothing_at(store: &Generations, path: &str) -> bool {
    let gives_an_acl =
        has_access_acl(&std::fs::File::open(store.directory(Revision::new(1)).join(path)).unwrap());
    if gives_an_acl {
        eprintln!("the temporary directory gives each file an ACL, so nothing links here");
    }
    gives_an_acl
}

/// Two generations that differ in `server.toml` share the master file of a zone, one file under
/// two names. A configuration file that did not change either is a copy in each.
#[cfg(unix)]
#[test]
fn an_unchanged_master_file_is_linked_and_another_file_copied() {
    let (_dir, store) = store();
    let zone = zone_text();
    staged(&store, 1, None, &with_zone("1", &zone));
    if links_nothing(&store) {
        return;
    }
    staged(&store, 2, Some(1), &with_zone("2", &zone));

    let (first, second) = (
        store.directory(Revision::new(1)),
        store.directory(Revision::new(2)),
    );
    assert_eq!(
        inode(&first.join(ZONE)).0,
        inode(&second.join(ZONE)).0,
        "one file"
    );
    assert_eq!(inode(&second.join(ZONE)).1, 2, "under two names");
    assert_ne!(
        inode(&first.join("blocking.toml")).0,
        inode(&second.join("blocking.toml")).0,
        "a configuration file is a copy"
    );
}

/// A configuration file larger than any zone of the test is copied, because the rule is by
/// kind and not by size, and a master file that changed is written new.
#[cfg(unix)]
#[test]
fn a_configuration_file_or_a_changed_master_file_is_copied() {
    let (_dir, store) = store();
    let zone = zone_text();
    let mut large = with_zone("1", &zone);
    let list = vec![b'#'; 2 * 1024 * 1024];
    large.insert(
        PathBuf::from("blocking.toml"),
        (list.clone(), Scope::Shared),
    );
    staged(&store, 1, None, &large);
    large.insert(
        PathBuf::from("server.toml"),
        (b"# 2 shared\n".to_vec(), Scope::Shared),
    );
    staged(&store, 2, Some(1), &large);
    let list_file = store.directory(Revision::new(2)).join("blocking.toml");
    assert_eq!(inode(&list_file).1, 1, "a large configuration file");

    let mut changed = zone.clone();
    changed[0] = b'#';
    staged(&store, 3, Some(2), &with_zone("3", &changed));
    assert_eq!(
        inode(&store.directory(Revision::new(3)).join(ZONE)).1,
        1,
        "a changed file"
    );
}

const LIST: &str = "blocklists/ours.txt";

/// The two files of [`files`] with a list file under `blocklists/`.
fn with_list(marker: &str, list: &[u8]) -> FileSet {
    let mut set = files(marker);
    set.insert(PathBuf::from(LIST), (list.to_vec(), Scope::Shared));
    set
}

/// A list file is linked as a master file is: two generations that differ in
/// `server.toml` share an unchanged list, one file under two names. A changed list is written
/// new. A parent list damaged on the disk fails the link, and the list is a copy that verifies.
#[cfg(unix)]
#[test]
fn an_unchanged_list_file_is_linked_and_a_changed_one_copied() {
    let (_dir, store) = store();
    let list = b"ads.example\n".repeat(64);
    staged(&store, 1, None, &with_list("1", &list));
    if links_nothing_at(&store, LIST) {
        return;
    }
    staged(&store, 2, Some(1), &with_list("2", &list));
    let (first, second) = (
        store.directory(Revision::new(1)),
        store.directory(Revision::new(2)),
    );
    assert_eq!(
        inode(&first.join(LIST)).0,
        inode(&second.join(LIST)).0,
        "one file"
    );
    assert_eq!(inode(&second.join(LIST)).1, 2, "under two names");

    let mut changed = list.clone();
    changed[0] = b'#';
    staged(&store, 3, Some(2), &with_list("3", &changed));
    assert_eq!(
        inode(&store.directory(Revision::new(3)).join(LIST)).1,
        1,
        "a changed list"
    );
    assert_eq!(
        inode(&second.join(LIST)).1,
        2,
        "the shared list stays shared"
    );

    let mut damaged = changed.clone();
    damaged[3] = b'!';
    std::fs::write(store.directory(Revision::new(3)).join(LIST), &damaged).unwrap();
    let staged = store
        .stage(
            Revision::new(4),
            Some(Revision::new(3)),
            &with_list("4", &changed),
            Vec::new(),
        )
        .unwrap();
    let generation = staged.generation().clone();
    store.activate(staged).unwrap();
    let copy = store.directory(Revision::new(4)).join(LIST);
    assert_eq!(inode(&copy).1, 1, "a copy where the link fails");
    store.verify(&generation).unwrap();
    assert_eq!(std::fs::read(&copy).unwrap(), changed);
}

/// A list file outside `blocklists/` stays a copy of its own in each generation, as every
/// other configuration file does: the link is by place, and the place is `blocklists/`.
#[cfg(unix)]
#[test]
fn an_unchanged_list_file_at_another_place_is_copied() {
    let (_dir, store) = store();
    let list = b"ads.example\n".repeat(64);
    let with_other = |marker: &str| {
        let mut set = with_list(marker, &list);
        set.insert(
            PathBuf::from("lists/ours.txt"),
            (list.clone(), Scope::Shared),
        );
        set
    };
    staged(&store, 1, None, &with_other("1"));
    if links_nothing_at(&store, LIST) {
        return;
    }
    staged(&store, 2, Some(1), &with_other("2"));
    let other = Path::new("lists/ours.txt");
    assert_eq!(
        inode(&store.directory(Revision::new(2)).join(other)).1,
        1,
        "a copy"
    );
    assert_ne!(
        inode(&store.directory(Revision::new(1)).join(other)).0,
        inode(&store.directory(Revision::new(2)).join(other)).0,
        "two files"
    );
    assert_eq!(
        inode(&store.directory(Revision::new(2)).join(LIST)).1,
        2,
        "the list beside it links"
    );
}

/// A parent file damaged on the disk is never linked: the stage compares the bytes, writes the
/// file fresh, and the new generation verifies.
#[cfg(unix)]
#[test]
fn a_damaged_parent_file_is_not_linked() {
    let (_dir, store) = store();
    let zone = zone_text();
    staged(&store, 1, None, &with_zone("1", &zone));
    let mut damaged = zone.clone();
    damaged[7] = b'!';
    std::fs::write(store.directory(Revision::new(1)).join(ZONE), &damaged).unwrap();

    let staged = store
        .stage(
            Revision::new(2),
            Some(Revision::new(1)),
            &with_zone("2", &zone),
            Vec::new(),
        )
        .unwrap();
    let generation = staged.generation().clone();
    store.activate(staged).unwrap();
    assert_eq!(
        inode(&store.directory(Revision::new(2)).join(ZONE)).1,
        1,
        "a copy"
    );
    store.verify(&generation).unwrap();
}

/// A parent file whose mode was widened after its stage is copied, so the next generation has
/// the mode a copy gets rather than the widened one of the shared inode.
#[cfg(unix)]
#[test]
fn a_parent_file_with_another_mode_is_not_linked() {
    use std::os::unix::fs::PermissionsExt as _;
    let (_dir, store) = store();
    let zone = zone_text();
    staged(&store, 1, None, &with_zone("1", &zone));
    let widened = store.directory(Revision::new(1)).join(ZONE);
    std::fs::set_permissions(&widened, std::fs::Permissions::from_mode(0o666)).unwrap();

    staged(&store, 2, Some(1), &with_zone("2", &zone));
    let copy = store.directory(Revision::new(2)).join(ZONE);
    assert_eq!(inode(&copy).1, 1, "a copy");
    let mode = std::fs::metadata(&copy).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode, crate::CONFIG_FILE_MODE);
}

/// A parent file with an access ACL is copied, because the mode bits do not show the named
/// entries that a link would carry into the next generation. Where the filesystem takes no
/// ACL, there is nothing to test.
#[cfg(target_os = "linux")]
#[test]
fn a_parent_file_with_an_acl_is_not_linked() {
    let (_dir, store) = store();
    let zone = zone_text();
    staged(&store, 1, None, &with_zone("1", &zone));
    let granted = store.directory(Revision::new(1)).join(ZONE);

    // The access ACL of mode 0640 with one named user who reads: version 2, then entries
    // of a tag, the permissions and an id, in the order the kernel keeps them.
    let mut acl = 2_u32.to_le_bytes().to_vec();
    let entry = |tag: u16, permissions: u16, id: u32| {
        [
            &tag.to_le_bytes()[..],
            &permissions.to_le_bytes(),
            &id.to_le_bytes(),
        ]
        .concat()
    };
    let unset = u32::MAX;
    acl.extend(entry(0x01, 6, unset)); // the owner reads and writes
    acl.extend(entry(0x02, 4, 4242)); // user 4242 reads
    acl.extend(entry(0x04, 4, unset)); // the group reads
    acl.extend(entry(0x10, 4, unset)); // the mask
    acl.extend(entry(0x20, 0, unset)); // others nothing
    match rustix::fs::lsetxattr(
        &granted,
        "system.posix_acl_access",
        &acl,
        rustix::fs::XattrFlags::empty(),
    ) {
        Err(rustix::io::Errno::NOTSUP) => {
            eprintln!("the temporary directory takes no ACL, so there is nothing to test");
            return;
        }
        other => other.unwrap(),
    }
    assert!(has_access_acl(&std::fs::File::open(&granted).unwrap()));

    staged(&store, 2, Some(1), &with_zone("2", &zone));
    // A copy, and not what ACL it has: a default ACL on the temporary directory gives the copy
    // one of its own. Review found that assertion fragile.
    assert_eq!(
        inode(&store.directory(Revision::new(2)).join(ZONE)).1,
        1,
        "a copy"
    );

    // A default ACL set on the store after the stage of the parent: a copy takes it and a link
    // would not, so the file of a parent with no ACL is copied too.
    let root = store
        .directory(Revision::new(2))
        .parent()
        .unwrap()
        .to_path_buf();
    rustix::fs::lsetxattr(
        &root,
        "system.posix_acl_default",
        &acl,
        rustix::fs::XattrFlags::empty(),
    )
    .unwrap();
    staged(&store, 3, Some(2), &with_zone("3", &zone));
    assert_eq!(
        inode(&store.directory(Revision::new(3)).join(ZONE)).1,
        1,
        "a copy"
    );
}

/// The parent going, as pruning makes it go, leaves the linked file in the child whole.
#[cfg(unix)]
#[test]
fn a_linked_file_outlives_its_parent() {
    let (_dir, store) = store();
    let zone = zone_text();
    staged(&store, 1, None, &with_zone("1", &zone));
    if links_nothing(&store) {
        return;
    }
    let staged = store
        .stage(
            Revision::new(2),
            Some(Revision::new(1)),
            &with_zone("2", &zone),
            Vec::new(),
        )
        .unwrap();
    let generation = staged.generation().clone();
    store.activate(staged).unwrap();
    let kept = store.directory(Revision::new(2)).join(ZONE);
    assert_eq!(inode(&kept).1, 2, "a link, before the parent goes");

    std::fs::remove_dir_all(store.directory(Revision::new(1))).unwrap();
    assert_eq!(inode(&kept).1, 1, "one name left");
    store.verify(&generation).unwrap();
    assert_eq!(std::fs::read(&kept).unwrap(), zone);
}

#[test]
fn a_first_boot_has_no_active_revision() {
    let (_dir, store) = store();
    assert_eq!(store.current().unwrap(), None);
    assert!(store.revisions().is_empty());
}

/// Each record that a stage writes has a nonce of its own: the same revision with the same
/// files in two stores, as after a restore that brings a revision number back, has two
/// identities. A record of an older build has no nonce, reads back with none, and is named
/// by the digest of its bytes.
#[test]
fn each_record_has_a_nonce_of_its_own() {
    let (_one, first) = store();
    let (_two, second) = store();
    let a = first
        .stage(Revision::new(1), None, &files("same"), Vec::new())
        .unwrap();
    let b = second
        .stage(Revision::new(1), None, &files("same"), Vec::new())
        .unwrap();
    let (a, b) = (a.generation(), b.generation());
    assert!(a.nonce.is_some() && b.nonce.is_some(), "{a:?}");
    assert_ne!(a.nonce, b.nonce);
    assert_eq!(a.manifest, b.manifest);
    let (bytes_a, bytes_b) = (a.to_bytes().unwrap(), b.to_bytes().unwrap());
    assert_ne!(a.identity(&bytes_a), b.identity(&bytes_b));
    assert_eq!(ConfigGeneration::from_bytes(&bytes_a).unwrap(), *a);
    // A record read twice has one identity.
    let again = ConfigGeneration::from_bytes(&bytes_a).unwrap();
    assert_eq!(again.identity(&bytes_a), a.identity(&bytes_a));
}

/// Two records with no nonce, as an older build wrote them, under one revision and with other
/// files, have two identities: the digest of the stored bytes covers every file. The same
/// stored record, read twice, has one.
#[test]
fn records_with_no_nonce_are_named_by_their_files() {
    let entry = |digest: u8| {
        format!(
            "revision = 4\ndeletions = []\n\n[[manifest]]\npath = \"server.toml\"\nbytes = 3\n\
                 digest = [{}]\nscope = \"shared\"\n",
            [digest; 32].map(|byte| byte.to_string()).join(", ")
        )
    };
    let (one, other) = (entry(1), entry(2));
    let first = ConfigGeneration::from_bytes(one.as_bytes()).unwrap();
    let second = ConfigGeneration::from_bytes(other.as_bytes()).unwrap();
    assert_eq!((first.nonce, second.nonce), (None, None));
    assert_eq!(first.revision, second.revision);
    assert_ne!(first.manifest, second.manifest);
    assert_ne!(
        first.identity(one.as_bytes()),
        second.identity(other.as_bytes())
    );
    let again = ConfigGeneration::from_bytes(one.as_bytes()).unwrap();
    assert_eq!(
        again.identity(one.as_bytes()),
        first.identity(one.as_bytes())
    );
}

/// Each field of a fixed length in a record reads at its length alone: the id of a journal and
/// the command of a thaw at 16 bytes, the checksum of a mark at 32. A list of one byte less or
/// more, or a value past a byte, does not read. The reader of a fixed array of serde took a
/// longer list and kept its start.
#[test]
fn each_field_of_a_fixed_length_reads_at_its_length() {
    let mark = JournalMark {
        journal: [11; 16],
        sequence: 3,
        checksum: [22; 32],
    };
    let generation = ConfigGeneration {
        revision: Revision::new(2),
        parent_revision: Some(Revision::new(1)),
        manifest: Vec::new(),
        deletions: Vec::new(),
        journals: vec![ZoneMarks {
            zone: "home-arpa".into(),
            base: mark,
            head: mark,
        }],
        unmarked: Vec::new(),
        thaws: vec![ThawRecord {
            zone: "home-arpa".into(),
            sequence: 4,
            serial_before: Serial::new(7),
            serial_after: Serial::new(9),
            time: 1_700_000_000,
            command: [33; 16],
            bumped_from: None,
        }],
        moves: Vec::new(),
        catalogs: Default::default(),
        nonce: None,
    };
    let text = String::from_utf8(generation.to_bytes().unwrap()).unwrap();
    assert_eq!(
        ConfigGeneration::from_bytes(text.as_bytes()).unwrap(),
        generation
    );
    let list = |value: &str, count: usize| format!("[{}]", vec![value; count].join(", "));
    for (value, length) in [("11", 16), ("22", 32), ("33", 16)] {
        let whole = list(value, length);
        assert!(text.contains(&whole), "{whole} in {text}");
        let mut wide = vec![value; length - 1];
        wide.push("256");
        for bad in [
            list(value, length - 1),
            list(value, length + 1),
            format!("[{}]", wide.join(", ")),
        ] {
            let changed = text.replacen(&whole, &bad, 1);
            assert!(
                ConfigGeneration::from_bytes(changed.as_bytes()).is_err(),
                "{bad} read in place of {whole}"
            );
        }
    }
}

/// A nonce that is not 16 bytes does not read, so no record carries an empty or a short one.
#[test]
fn a_nonce_that_is_not_sixteen_bytes_does_not_read() {
    let record =
        |nonce: &str| format!("revision = 1\nmanifest = []\ndeletions = []\nnonce = {nonce}\n");
    let sixteen = format!("[{}]", ["7"; 16].join(", "));
    assert_eq!(
        ConfigGeneration::from_bytes(record(&sixteen).as_bytes())
            .unwrap()
            .nonce,
        Some([7; 16])
    );
    for bad in [
        "[]",
        "[1, 2]",
        "\"00112233445566778899aabbccddeeff\"",
        "\"\"",
    ] {
        assert!(
            ConfigGeneration::from_bytes(record(bad).as_bytes()).is_err(),
            "{bad} read"
        );
    }
    let long = format!("[{}]", ["7"; 17].join(", "));
    assert!(ConfigGeneration::from_bytes(record(&long).as_bytes()).is_err());
    let wide = format!("[{}, 256]", ["7"; 15].join(", "));
    assert!(ConfigGeneration::from_bytes(record(&wide).as_bytes()).is_err());
}

#[test]
fn a_staged_generation_becomes_active_only_when_the_pointer_moves() {
    let (_dir, store) = store();
    let staged = store
        .stage(Revision::new(1), None, &files("one"), Vec::new())
        .unwrap();

    assert_eq!(store.current().unwrap(), None, "staging moved the pointer");
    assert!(
        store.directory(Revision::new(1)).is_dir(),
        "the files were not written"
    );

    assert_eq!(store.activate(staged).unwrap(), 1);
    assert_eq!(store.current().unwrap(), Some(Revision::new(1)));
}

/// The pointer decides and nothing else, so a staged revision that sorts
/// last does not become active by being newest.
#[test]
fn the_pointer_decides_and_not_the_sort_order() {
    let (_dir, store) = store();
    make(&store, 5);
    let _sixth = store
        .stage(
            Revision::new(6),
            Some(Revision::new(5)),
            &files("six"),
            Vec::new(),
        )
        .unwrap();

    assert_eq!(store.revisions(), vec![1, 2, 3, 4, 5, 6]);
    assert_eq!(
        store.current().unwrap(),
        Some(Revision::new(5)),
        "the newest directory won"
    );
}

/// A stage that is interrupted leaves nothing running and nothing behind.
#[test]
fn an_interrupted_stage_is_deleted_at_the_next_start() {
    let (dir, store) = store();
    make(&store, 1);

    // What an interrupted stage leaves: a directory under the staging name.
    let staging = dir.path().join(DIRECTORY).join(".staging.2");
    std::fs::create_dir_all(&staging).unwrap();
    std::fs::write(staging.join("node.toml"), "half").unwrap();

    Generations::new(dir.path())
        .prepare(Ownership::Owner)
        .unwrap();

    assert!(!staging.exists(), "the interrupted stage survived");
    assert_eq!(store.current().unwrap(), Some(Revision::new(1)));
    assert_eq!(store.revisions(), vec![1]);
}

/// A file changed under a generation is caught, and the message says which.
#[test]
fn a_damaged_generation_does_not_verify_and_the_message_names_the_file() {
    let (_dir, store) = store();
    let recorded = make(&store, 1);

    let path = store.directory(Revision::new(1)).join("server.toml");
    let mut bytes = std::fs::read(&path).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xff;
    std::fs::write(&path, &bytes).unwrap();

    let error = store.verify(&recorded[0]).expect_err("a byte was flipped");
    let text = error.to_string();
    assert!(text.contains("server.toml"), "{text}");
    assert!(text.contains("hash"), "{text}");
}

/// The length is checked before the hash, so a truncation says so plainly.
#[test]
fn a_truncated_file_is_reported_as_a_length() {
    let (_dir, store) = store();
    let recorded = make(&store, 1);

    std::fs::write(store.directory(Revision::new(1)).join("node.toml"), "").unwrap();

    let error = store
        .verify(&recorded[0])
        .expect_err("the file was emptied");
    let text = error.to_string();
    assert!(text.contains("node.toml"), "{text}");
    assert!(text.contains("0 bytes"), "{text}");
}

/// A revision is written once. Writing over one would change what an older
/// generation is, which is the one thing the numbering promises it cannot.
#[test]
fn a_revision_that_exists_is_not_written_again() {
    let (_dir, store) = store();
    make(&store, 1);

    let error = store
        .stage(Revision::new(1), None, &files("again"), Vec::new())
        .expect_err("revision 1 is already there");
    assert!(error.to_string().contains("already exists"), "{error}");
}

#[test]
fn every_file_carries_its_scope() {
    let (_dir, store) = store();
    let recorded = make(&store, 1);

    let scopes: Vec<(PathBuf, Scope)> = recorded[0]
        .manifest
        .iter()
        .map(|entry| (entry.path.clone(), entry.scope))
        .collect();
    assert!(scopes.contains(&(PathBuf::from("node.toml"), Scope::Local)));
    assert!(scopes.contains(&(PathBuf::from("server.toml"), Scope::Shared)));

    // Which is what lets the shared subset be taken without a second list.
    let shared: Vec<&FileEntry> = recorded[0]
        .manifest
        .iter()
        .filter(|entry| entry.scope == Scope::Shared)
        .collect();
    assert_eq!(shared.len(), 1);
    assert_eq!(shared[0].path, PathBuf::from("server.toml"));
}

/// A generation holding files its manifest does not name is refused with the lowest of them,
/// whatever order the directory lists them in. The names are collected one file at a time, and
/// collecting them in the order of the listing named another file on another disk. Review found
/// it. Twenty files past `a.toml`, one of them in a directory, so a listing that puts `a.toml`
/// first by chance is rare.
#[test]
fn a_generation_with_unnamed_files_is_refused_with_the_lowest() {
    let (_dir, store) = store();
    let staged = store
        .stage(Revision::new(1), None, &files("one"), Vec::new())
        .unwrap();
    let generation = staged.generation().clone();
    store.activate(staged).unwrap();
    let directory = store.directory(Revision::new(1));
    std::fs::create_dir_all(directory.join("z")).unwrap();
    std::fs::write(directory.join("z/b.toml"), "# unnamed\n").unwrap();
    for at in 0..19 {
        std::fs::write(directory.join(format!("y-{at}.toml")), "# unnamed\n").unwrap();
    }
    std::fs::write(directory.join("a.toml"), "# unnamed\n").unwrap();

    let error = store.verify(&generation).unwrap_err().to_string();
    assert!(error.contains("not in what was recorded"), "{error}");
    assert!(error.contains("a.toml"), "{error}");
}

/// The count on its own, with no ancestors named.
#[test]
fn pruning_keeps_the_newest_ten() {
    let (_dir, store) = store();
    make(&store, 15);
    store.prune(&BTreeSet::new()).unwrap();

    assert_eq!(store.revisions(), (6..=15).collect::<Vec<_>>());
    assert_eq!(store.current().unwrap(), Some(Revision::new(15)));
}

/// A revision the caller names as an ancestor of the running generation is
/// kept, whatever the count says.
///
/// The numbers a refused change takes are what makes this matter. Ten of them
/// used to be enough to take every revision a rollback could name, because
/// the count cannot tell a number that was activated from a number that was
/// allocated and thrown away. Found by review.
#[test]
fn pruning_keeps_the_ancestors_the_caller_names() {
    let (_dir, store) = store();
    make(&store, 3);

    // Twelve more numbers, staged and never activated.
    for revision in 4..=15 {
        store
            .stage(
                Revision::new(revision),
                Some(Revision::new(revision - 1)),
                &files("staged"),
                Vec::new(),
            )
            .unwrap();
    }

    let ancestors: BTreeSet<Revision> = [1, 2].into_iter().map(Revision::new).collect();
    store.prune(&ancestors).unwrap();

    for revision in [1, 2, 3] {
        assert!(
            store.directory(Revision::new(revision)).is_dir(),
            "pruning deleted revision {revision}, which a rollback could reach"
        );
    }
    assert!(
        !store.directory(Revision::new(4)).is_dir(),
        "nothing was pruned, so the count is not bounding the directory"
    );
    assert_eq!(store.current().unwrap(), Some(Revision::new(3)));
}

/// Delete all but the newest [`KEEP`], and never the active one.
///
/// The active generation survives however old it is.
///
/// Staging does not activate, so a run that stages many revisions and
/// activates none leaves the pointer on an old number. Pruning by age alone
/// would then delete the running configuration.
#[test]
fn pruning_keeps_the_active_generation_however_old() {
    let (_dir, store) = store();
    make(&store, 2);
    assert_eq!(store.current().unwrap(), Some(Revision::new(2)));

    // Thirteen more staged and never activated.
    for revision in 3..=15 {
        store
            .stage(
                Revision::new(revision),
                Some(Revision::new(revision - 1)),
                &files("staged"),
                Vec::new(),
            )
            .unwrap();
    }

    store.prune(&BTreeSet::new()).unwrap();

    assert!(
        store.directory(Revision::new(2)).is_dir(),
        "pruning deleted the running configuration"
    );
    assert_eq!(store.current().unwrap(), Some(Revision::new(2)));
    assert!(
        !store.directory(Revision::new(1)).is_dir(),
        "nothing was pruned at all"
    );
}

/// A reader never sees half a pointer.
///
/// The reader reads the raw file, so a partial write shows up as text that
/// is not a revision rather than being parsed away. It reads until it has
/// seen the new value, so the test cannot pass by finishing before the
/// write happened, which is how the first version of it passed with the
/// pointer write deleted. Found by review.
#[test]
fn the_pointer_is_never_read_half_written() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let (dir, store) = store();
    make(&store, 1);
    let pointer = dir.path().join(DIRECTORY).join(POINTER);
    let second = store
        .stage(
            Revision::new(2),
            Some(Revision::new(1)),
            &files("two"),
            Vec::new(),
        )
        .unwrap();

    let flipped = AtomicBool::new(false);
    let seen = std::thread::scope(|scope| {
        let reader = scope.spawn(|| {
            let mut seen = Vec::new();
            // Until the write has happened and been observed, with a
            // deadline so a failure is a failed test rather than a hang.
            let stop = std::time::Instant::now() + std::time::Duration::from_secs(2);
            while std::time::Instant::now() < stop {
                // Every read must succeed. Ignoring the failures would let
                // a writer that unlinks the pointer before renaming its
                // replacement pass: every `NotFound` in the gap would
                // disappear and only the two whole values would be seen.
                // Found by review.
                let text = std::fs::read_to_string(&pointer)
                    .expect("the pointer was not readable at some moment");
                let done = text == "2\n";
                seen.push(text);
                if done && flipped.load(Ordering::Acquire) {
                    break;
                }
            }
            seen
        });
        store.activate(second).unwrap();
        flipped.store(true, Ordering::Release);
        reader.join().unwrap()
    });

    // Every read is one of the two whole values. Anything else is a reader
    // that saw a write in progress.
    for text in &seen {
        assert!(
            text == "1\n" || text == "2\n",
            "a reader saw {text:?}, which was never a whole pointer"
        );
    }
    assert!(
        seen.iter().any(|text| text == "2\n"),
        "the reader never saw the new revision, so this proved nothing"
    );
}

/// Rollback writes a new revision holding an old one's content, so the
/// history stays append-only and two configurations never share a number.
#[test]
fn a_rollback_moves_the_revision_forward() {
    let (_dir, store) = store();
    let recorded = make(&store, 3);

    let staged = store
        .rollback(Revision::new(4), &recorded[2], &recorded[0])
        .unwrap();
    let revision = store.activate(staged).unwrap();

    assert_eq!(revision, 4, "the number went backwards");
    assert_eq!(store.current().unwrap(), Some(Revision::new(4)));
    assert_eq!(
        std::fs::read(store.directory(Revision::new(4)).join("node.toml")).unwrap(),
        std::fs::read(store.directory(Revision::new(1)).join("node.toml")).unwrap(),
        "the new revision does not hold the old content"
    );
    // The old one is untouched: a rollback copies rather than moving.
    assert!(store.directory(Revision::new(1)).is_dir());
}

/// A rollback records what the generation it follows had and the restored
/// content does not.
///
/// The restored generation's own deletions describe a different transition,
/// so copying them loses every file the rollback was meant to remove.
#[test]
fn a_rollback_records_what_the_new_revision_drops() {
    let (_dir, store) = store();

    // Revision 1 holds the usual pair.
    let staged = store
        .stage(Revision::new(1), None, &files("one"), Vec::new())
        .unwrap();
    let first = staged.generation().clone();
    store.activate(staged).unwrap();

    // Revision 2 adds a file.
    let mut more = files("two");
    more.insert(
        PathBuf::from("blocking.toml"),
        (b"# added\n".to_vec(), Scope::Shared),
    );
    let staged = store
        .stage(Revision::new(2), Some(Revision::new(1)), &more, Vec::new())
        .unwrap();
    let second = staged.generation().clone();
    store.activate(staged).unwrap();

    // Going back to 1 has to say that the added file goes.
    let staged = store.rollback(Revision::new(3), &second, &first).unwrap();
    assert_eq!(
        staged.generation().deletions,
        vec![PathBuf::from("blocking.toml")],
        "the rollback did not record the file it drops"
    );
    assert_eq!(staged.generation().parent_revision, Some(Revision::new(2)));
}

/// A rollback reads the old generation again after its check through held directories, so a
/// file swapped for a pipe between the check and the read is refused at once. The read by the
/// path waited on the pipe for a writer. The pipe comes at the second open of the file, which
/// is the read of the rollback: the first is the check.
#[cfg(unix)]
#[test]
fn a_rollback_does_not_wait_on_a_pipe_swapped_in_after_its_check() {
    let (dir, store) = store();
    let recorded = make(&store, 2);
    let file = store.directory(Revision::new(1)).join("node.toml");
    let (sent, got) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut opens = 0;
        let _hooked = crate::walk::hook(move |path, point| {
            if point == crate::walk::Point::File && path == file {
                opens += 1;
                if opens == 2 {
                    std::fs::remove_file(&file).unwrap();
                    let made = std::process::Command::new("mkfifo")
                        .arg(&file)
                        .status()
                        .expect("mkfifo runs on every Unix");
                    assert!(made.success(), "mkfifo said {made}");
                }
            }
        });
        let done = store.rollback(Revision::new(3), &recorded[1], &recorded[0]);
        let _ = sent.send(done.map(|_| ()).map_err(|error| error.to_string()));
        drop(dir);
    });
    let done = got
        .recv_timeout(std::time::Duration::from_secs(60))
        .expect("the rollback waited on the pipe");
    let error = done.expect_err("a pipe is no file to roll back to");
    assert!(
        error.contains("node.toml") && error.contains("not a regular file"),
        "{error}"
    );
}

/// A file of the old generation that grows between the check of a rollback and its read is
/// refused by its recorded length, and the message says so.
#[cfg(unix)]
#[test]
fn a_rollback_refuses_a_file_that_grew_after_its_check() {
    let (_dir, store) = store();
    let recorded = make(&store, 2);
    let file = store.directory(Revision::new(1)).join("node.toml");
    let mut opens = 0;
    let _hooked = crate::walk::hook(move |path, point| {
        if point == crate::walk::Point::File && path == file {
            opens += 1;
            if opens == 2 {
                use std::io::Write as _;
                let mut grown = std::fs::OpenOptions::new()
                    .append(true)
                    .open(&file)
                    .unwrap();
                grown.write_all(b"# more\n").unwrap();
            }
        }
    });
    let error = store
        .rollback(Revision::new(3), &recorded[1], &recorded[0])
        .map(|_| ())
        .expect_err("a file past its recorded length was taken")
        .to_string();
    assert!(error.contains("is longer than the"), "{error}");
}

/// A manifest that names one path twice does not verify, whichever of the two entries is the
/// wrong one. A map of the entries kept the last, so a wrong entry before a right one passed.
#[test]
fn a_manifest_with_one_path_twice_does_not_verify() {
    let (_dir, store) = store();
    let recorded = make(&store, 1);
    let right = recorded[0].manifest[0].clone();
    let wrong = FileEntry {
        digest: [0; 32],
        ..right.clone()
    };
    for twice in [
        vec![wrong.clone(), right.clone()],
        vec![right.clone(), wrong.clone()],
    ] {
        let mut generation = recorded[0].clone();
        generation.manifest.retain(|entry| entry.path != right.path);
        generation.manifest.extend(twice);
        let error = store
            .verify(&generation)
            .expect_err("one path twice verified")
            .to_string();
        assert!(error.contains("recorded twice"), "{error}");
    }
}

/// A rollback to a damaged generation is refused rather than copying the
/// damage into a new revision and calling it a restore.
#[test]
fn a_rollback_to_a_damaged_generation_is_refused() {
    let (_dir, store) = store();
    let recorded = make(&store, 2);

    std::fs::write(
        store.directory(Revision::new(1)).join("node.toml"),
        "damaged",
    )
    .unwrap();

    let error = store
        .rollback(Revision::new(3), &recorded[1], &recorded[0])
        .expect_err("revision 1 is damaged");
    assert!(error.to_string().contains("node.toml"), "{error}");
    assert!(
        !store.directory(Revision::new(3)).exists(),
        "it staged the damage anyway"
    );
}

/// A file set is data. It arrives from a command and later from a peer, so
/// a path in it must not be able to name the pointer that decides what is
/// running, or a generation that is meant to be immutable.
#[test]
fn a_path_that_leaves_the_generation_is_refused() {
    let (_dir, store) = store();
    make(&store, 1);
    let before = std::fs::read(store.directory(Revision::new(1)).join("node.toml")).unwrap();

    for escape in [
        "../current",
        "../1/node.toml",
        "a/../../current",
        "/etc/passwd",
    ] {
        let mut set = FileSet::new();
        set.insert(PathBuf::from(escape), (b"owned\n".to_vec(), Scope::Local));

        let error = store
            .stage(Revision::new(2), Some(Revision::new(1)), &set, Vec::new())
            .err()
            .unwrap_or_else(|| panic!("{escape} was accepted"));
        assert!(error.to_string().contains("leaves"), "{escape}: {error}");
    }

    assert_eq!(
        store.current().unwrap(),
        Some(Revision::new(1)),
        "the pointer was written over"
    );
    assert_eq!(
        std::fs::read(store.directory(Revision::new(1)).join("node.toml")).unwrap(),
        before,
        "an older generation was written over"
    );
}

/// A set with one bad path in it writes nothing, rather than half of itself.
#[test]
fn one_bad_path_stops_the_whole_set() {
    let (_dir, store) = store();
    let mut set = files("one");
    set.insert(PathBuf::from("../escape"), (b"no\n".to_vec(), Scope::Local));

    store
        .stage(Revision::new(1), None, &set, Vec::new())
        .expect_err("the set holds a path that leaves");
    assert!(
        !store.directory(Revision::new(1)).exists(),
        "it wrote part of the set"
    );
}

/// A directory named like a revision but not the name this store writes is
/// ignored. `prune` deletes by rebuilding the path from the number, so a
/// name it cannot rebuild is one it would count and never delete, pushing a
/// real revision past the cutoff.
#[test]
fn a_name_that_is_not_a_canonical_revision_is_not_a_revision() {
    let (dir, store) = store();
    make(&store, 2);
    let root = dir.path().join(DIRECTORY);

    for name in ["010", "+3", "0001", "twelve"] {
        std::fs::create_dir_all(root.join(name)).unwrap();
    }

    assert_eq!(
        store.revisions(),
        vec![1, 2],
        "a non-canonical name counted"
    );
}

/// A pointer that cannot be read is not the same as no pointer. Pruning
/// without knowing what is active can delete what is running.
#[test]
fn an_unreadable_pointer_stops_pruning_rather_than_reading_as_a_first_boot() {
    let (dir, store) = store();
    make(&store, 1);
    std::fs::write(dir.path().join(DIRECTORY).join("current"), "nonsense\n").unwrap();

    let error = store.current().expect_err("that is not a revision");
    assert!(error.to_string().contains("not a revision"), "{error}");
    assert!(
        store.prune(&BTreeSet::new()).is_err(),
        "it pruned without knowing what was running"
    );
}

/// Staging in one store and activating in another would point a pointer at
/// a directory that is not under it.
#[test]
fn a_generation_cannot_be_activated_under_a_different_store() {
    let (_dir_a, a) = store();
    let (_dir_b, b) = store();
    let staged = a
        .stage(Revision::new(1), None, &files("one"), Vec::new())
        .unwrap();

    let error = b.activate(staged).expect_err("that is not b's generation");
    assert!(error.to_string().contains("cannot be activated"), "{error}");
    assert_eq!(b.current().unwrap(), None, "b's pointer moved");
}

/// A recorded generation can be activated again. `stage` refuses a revision that
/// already exists, so without `reopen` a command left staged by the last run could
/// never be finished.
#[test]
fn a_recorded_generation_can_be_activated_again() {
    let (_dir, store) = store();
    let recorded = make(&store, 3);
    store.activate(store.reopen(&recorded[2]).unwrap()).unwrap();
    assert_eq!(store.current().unwrap(), Some(Revision::new(3)));

    // And an older one, which is what a rollback reads.
    let staged = store.reopen(&recorded[1]).unwrap();
    assert_eq!(store.activate(staged).unwrap(), 2);
    assert_eq!(store.current().unwrap(), Some(Revision::new(2)));
}

/// `reopen` checks before it hands back something activatable, so a damaged
/// generation cannot be made to run.
#[test]
fn reopening_a_damaged_generation_is_refused() {
    let (_dir, store) = store();
    let recorded = make(&store, 2);
    std::fs::write(
        store.directory(Revision::new(1)).join("node.toml"),
        "damaged",
    )
    .unwrap();

    let error = store
        .reopen(&recorded[0])
        .expect_err("revision 1 is damaged");
    assert!(error.to_string().contains("node.toml"), "{error}");
}

/// A file in a subdirectory is written, and the manifest names it by the
/// relative path, so a generation can be moved.
///
/// The read-back inside `stage` has no test of its own, and that is a
/// limit worth stating rather than hiding: the manifest is computed from
/// the same bytes that were written, so nothing a test can arrange makes
/// the two disagree. What it guards against is the filesystem returning
/// success for a write that did not land, which needs a fault injected
/// below this crate.
#[test]
fn a_file_in_a_subdirectory_is_written_and_named_relatively() {
    let (_dir, store) = store();

    let mut set = files("one");
    set.insert(
        PathBuf::from("zones/example-test/zone.toml"),
        (b"# a zone\n".to_vec(), Scope::Shared),
    );
    let staged = store
        .stage(Revision::new(1), None, &set, Vec::new())
        .unwrap();

    assert_eq!(staged.generation().manifest.len(), 3);
    assert!(
        store
            .directory(Revision::new(1))
            .join("zones/example-test/zone.toml")
            .is_file()
    );
    assert!(
        staged
            .generation()
            .manifest
            .iter()
            .all(|entry| entry.path.is_relative()),
        "a manifest entry is not relative"
    );
}

/// The files and directories a generation is made of get the modes of the
/// config root, 0640 and 0750, whatever the umask says.
#[cfg(unix)]
#[test]
fn a_generation_is_written_with_0640_and_0750() {
    use std::os::unix::fs::PermissionsExt;

    let (_dir, store) = store();
    let mut set = files("one");
    set.insert(
        PathBuf::from("zones/example-test/zone.toml"),
        (b"# a zone\n".to_vec(), Scope::Shared),
    );
    store
        .stage(Revision::new(1), None, &set, Vec::new())
        .unwrap();

    let file = std::fs::metadata(store.directory(Revision::new(1)).join("node.toml")).unwrap();
    assert_eq!(file.permissions().mode() & 0o777, crate::CONFIG_FILE_MODE);

    let nested =
        std::fs::metadata(store.directory(Revision::new(1)).join("zones/example-test")).unwrap();
    assert_eq!(nested.permissions().mode() & 0o777, crate::DIRECTORY_MODE);
}

/// An empty manifest describes nothing, so verifying it would pass without
/// reading a byte. A generation is the whole file set.
#[test]
fn a_generation_recorded_as_holding_nothing_cannot_be_reopened() {
    let (_dir, store) = store();
    let recorded = make(&store, 1);

    let empty = ConfigGeneration {
        manifest: Vec::new(),
        ..recorded[0].clone()
    };
    let error = store.reopen(&empty).expect_err("nothing is not a file set");
    assert!(error.to_string().contains("no files"), "{error}");
}

/// A generation directory that is a link is refused.
///
/// `revisions` does not count a link, so `prune` does not protect what it
/// points at: with the pointer on a linked revision, pruning would delete
/// the directory that is actually running.
#[cfg(unix)]
#[test]
fn a_generation_directory_that_is_a_link_is_refused() {
    let (dir, store) = store();
    let recorded = make(&store, 1);
    let root = dir.path().join(DIRECTORY);

    std::os::unix::fs::symlink(store.directory(Revision::new(1)), root.join("2")).unwrap();
    let linked = ConfigGeneration {
        revision: Revision::new(2),
        ..recorded[0].clone()
    };

    let error = store.reopen(&linked).expect_err("2 is a link");
    assert!(error.to_string().contains("symbolic link"), "{error}");
    assert_eq!(
        store.revisions(),
        vec![1],
        "a link was counted as a revision"
    );
}

/// A file in a generation that is a link is refused rather than followed to
/// something the right length somewhere else.
#[cfg(unix)]
#[test]
fn a_file_that_is_a_link_does_not_verify() {
    let (dir, store) = store();
    let recorded = make(&store, 1);

    let elsewhere = dir.path().join("elsewhere.toml");
    std::fs::write(
        &elsewhere,
        std::fs::read(store.directory(Revision::new(1)).join("node.toml")).unwrap(),
    )
    .unwrap();
    std::fs::remove_file(store.directory(Revision::new(1)).join("node.toml")).unwrap();
    std::os::unix::fs::symlink(
        &elsewhere,
        store.directory(Revision::new(1)).join("node.toml"),
    )
    .unwrap();

    let error = store
        .verify(&recorded[0])
        .expect_err("a link is not a regular file");
    assert!(error.to_string().contains("symbolic link"), "{error}");
}

/// `make_directory` reports every level it made, because every level has to
/// be flushed. Reporting only the deepest left the directory that names it
/// unflushed, so a power failure could lose the entry.
#[test]
fn making_a_directory_reports_every_level() {
    let dir = tempfile::tempdir().unwrap();
    let under = dir.path();

    let made = make_directory(under, &under.join("zones/example-test")).unwrap();
    assert_eq!(
        made,
        vec![under.join("zones"), under.join("zones/example-test")],
        "a level was made and not reported"
    );

    // Again, over what is already there, still reports both.
    let made = make_directory(under, &under.join("zones/example-test")).unwrap();
    assert_eq!(made.len(), 2);
}

/// A path outside the directory it is supposed to be under is an error, not
/// something to fall back on. Falling back let a root component reset the
/// walk and set modes outside the staging directory.
#[test]
fn making_a_directory_outside_the_staging_root_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let error = make_directory(dir.path(), Path::new("/tmp/elsewhere"))
        .expect_err("that is not under the staging root");
    assert!(error.to_string().contains("is not inside"), "{error}");
    assert!(!Path::new("/tmp/elsewhere").exists());
}

/// A link at any level below a generation, not only at the last component.
///
/// A `zones` that points into another revision verifies file by file,
/// because the contents it leads to are right. What it costs is pruning:
/// `revisions` does not count a link, so the revision the files really live
/// in can be deleted while a newer generation still needs them.
#[cfg(unix)]
#[test]
fn a_link_between_a_generation_and_its_files_is_refused() {
    let (_dir, store) = store();

    let mut set = files("one");
    set.insert(
        PathBuf::from("zones/example-test/zone.toml"),
        (b"# a zone\n".to_vec(), Scope::Shared),
    );
    let staged = store
        .stage(Revision::new(1), None, &set, Vec::new())
        .unwrap();
    let first = staged.generation().clone();
    store.activate(staged).unwrap();

    // Revision 2 is the same generation with its `zones` replaced by a link
    // into revision 1. Every file it names still reads correctly.
    let staged = store
        .stage(Revision::new(2), Some(Revision::new(1)), &set, Vec::new())
        .unwrap();
    let second = staged.generation().clone();
    store.activate(staged).unwrap();
    std::fs::remove_dir_all(store.directory(Revision::new(2)).join("zones")).unwrap();
    std::os::unix::fs::symlink(
        store.directory(Revision::new(1)).join("zones"),
        store.directory(Revision::new(2)).join("zones"),
    )
    .unwrap();

    let error = store
        .verify(&second)
        .expect_err("zones is a link into another revision");
    assert!(error.to_string().contains("symbolic link"), "{error}");

    // Revision 1 is untouched and still verifies, so the refusal is about
    // the link and not about the files it leads to.
    assert!(store.verify(&first).is_ok());
}

/// A stage that fails takes its revision number with it, so the number is
/// still free afterwards.
///
/// This is the path-check failing rather than the read-back. The read-back
/// has no test of its own and cannot: the manifest is computed from the
/// same bytes that were written, and the one input that used to make them
/// disagree, two keys naming one file, is now refused before any write.
/// What it guards is the filesystem reporting success for a write that did
/// not land, which needs a fault below this crate.
#[test]
fn a_stage_that_fails_leaves_its_revision_number_free() {
    let (_dir, store) = store();
    let mut set = files("one");
    set.insert(PathBuf::from("../escape"), (b"no\n".to_vec(), Scope::Local));

    store
        .stage(Revision::new(1), None, &set, Vec::new())
        .expect_err("a bad path");

    assert!(
        !store.directory(Revision::new(1)).exists(),
        "a revision number was taken"
    );
    assert!(store.revisions().is_empty());
    // And the number is still free.
    assert!(
        store
            .stage(Revision::new(1), None, &files("one"), Vec::new())
            .is_ok()
    );
}

/// Every file and every directory a generation is made of gets its mode, 0640
/// and 0750, including the levels in between.
///
/// This does not prove independence from the umask, and cannot: a test
/// cannot change the mask of a process it shares with every other test. The
/// code sets modes with `set_permissions`, which the mask does not filter,
/// rather than through `create_dir` or `OpenOptions`, which it does. Under
/// the usual mask of 022 both produce the same answer here, so this test
/// covers the levels and not the mask. Review pointed that out.
#[cfg(unix)]
#[test]
fn every_level_of_a_generation_gets_its_mode() {
    use std::os::unix::fs::PermissionsExt;

    let (dir, store) = store();
    let mut set = files("one");
    set.insert(
        PathBuf::from("zones/example-test/zone.toml"),
        (b"# a zone\n".to_vec(), Scope::Shared),
    );
    store
        .stage(Revision::new(1), None, &set, Vec::new())
        .unwrap();

    let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;

    assert_eq!(mode(&dir.path().join(DIRECTORY)), crate::DIRECTORY_MODE);
    assert_eq!(
        mode(&store.directory(Revision::new(1))),
        crate::DIRECTORY_MODE
    );
    // The intermediate directory too, which `create_dir_all` used to leave
    // at whatever it produced.
    assert_eq!(
        mode(&store.directory(Revision::new(1)).join("zones")),
        crate::DIRECTORY_MODE
    );
    assert_eq!(
        mode(&store.directory(Revision::new(1)).join("zones/example-test")),
        crate::DIRECTORY_MODE
    );
    assert_eq!(
        mode(&store.directory(Revision::new(1)).join("node.toml")),
        crate::CONFIG_FILE_MODE
    );
}

/// The flip is the point of no return, so everything is checked again
/// there: the directory is still a directory, and the files still match.
///
/// Glancing at the directory with `is_dir` was not enough. It follows a
/// link and says nothing about the contents, so a generation changed
/// between staging and activation would still have been pointed at.
/// Found by review.
#[test]
fn a_generation_that_changed_before_the_flip_is_not_activated() {
    // Gone.
    let (_first, gone) = store();
    make(&gone, 1);
    let staged = gone
        .stage(
            Revision::new(2),
            Some(Revision::new(1)),
            &files("two"),
            Vec::new(),
        )
        .unwrap();
    std::fs::remove_dir_all(gone.directory(Revision::new(2))).unwrap();
    gone.activate(staged).expect_err("it is not there");
    assert_eq!(
        gone.current().unwrap(),
        Some(Revision::new(1)),
        "the pointer moved anyway"
    );

    // Changed.
    let (_second, changed) = store();
    make(&changed, 1);
    let staged = changed
        .stage(
            Revision::new(2),
            Some(Revision::new(1)),
            &files("two"),
            Vec::new(),
        )
        .unwrap();
    // Same length, different bytes, so this proves the hash is compared
    // and not only the length. Found by review.
    let path = changed.directory(Revision::new(2)).join("node.toml");
    let mut bytes = std::fs::read(&path).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xff;
    std::fs::write(&path, &bytes).unwrap();
    let error = changed.activate(staged).expect_err("a file was changed");
    assert!(error.to_string().contains("node.toml"), "{error}");
    assert_eq!(
        changed.current().unwrap(),
        Some(Revision::new(1)),
        "the pointer moved anyway"
    );

    // Replaced by a link, which `is_dir` would have accepted.
    #[cfg(unix)]
    {
        let (_third, linked) = store();
        make(&linked, 1);
        let staged = linked
            .stage(
                Revision::new(2),
                Some(Revision::new(1)),
                &files("two"),
                Vec::new(),
            )
            .unwrap();
        std::fs::remove_dir_all(linked.directory(Revision::new(2))).unwrap();
        std::os::unix::fs::symlink(
            linked.directory(Revision::new(1)),
            linked.directory(Revision::new(2)),
        )
        .unwrap();

        let error = linked.activate(staged).expect_err("2 is a link now");
        assert!(error.to_string().contains("symbolic link"), "{error}");
        assert_eq!(linked.current().unwrap(), Some(Revision::new(1)));
    }
}

/// Two names for one file are refused, and only one spelling can produce
/// them.
///
/// `./node.toml` is a different key from `node.toml` and the same file, so
/// it is refused. `zones/./zone.toml` is not a second key at all: `Path`
/// compares by components and an internal `.` is dropped, so it and
/// `zones/zone.toml` are one entry in the set. The second half of this test
/// is what stops somebody adding a check for a case that cannot happen.
#[test]
fn a_leading_dot_is_refused_and_an_inner_one_is_not_a_second_name() {
    let (_dir, store) = store();

    let mut set = files("one");
    set.insert(
        PathBuf::from("./node.toml"),
        (b"# a second name\n".to_vec(), Scope::Local),
    );
    let error = store
        .stage(Revision::new(1), None, &set, Vec::new())
        .expect_err("./node.toml is a second name for node.toml");
    assert!(error.to_string().contains("`.` component"), "{error}");
    assert!(!store.directory(Revision::new(1)).exists());

    // The inner one is the same key, so the set holds one entry for it.
    let mut set = files("one");
    set.insert(
        PathBuf::from("zones/zone.toml"),
        (b"# first\n".to_vec(), Scope::Shared),
    );
    set.insert(
        PathBuf::from("zones/./zone.toml"),
        (b"# second\n".to_vec(), Scope::Shared),
    );
    assert_eq!(set.len(), 3, "an inner dot made a second key");

    let staged = store
        .stage(Revision::new(1), None, &set, Vec::new())
        .unwrap();
    assert_eq!(staged.generation().manifest.len(), 3);
}

/// A rollback runs the same check as everything else, so a damaged or empty
/// generation cannot be restored. Nothing else covers that call.
#[test]
fn a_rollback_will_not_restore_a_generation_that_holds_nothing() {
    let (_dir, store) = store();
    let recorded = make(&store, 2);

    let empty = ConfigGeneration {
        manifest: Vec::new(),
        ..recorded[0].clone()
    };
    let error = store
        .rollback(Revision::new(3), &recorded[1], &empty)
        .expect_err("nothing is not a file set");
    // The message from `check`, not the one `stage` would give for the empty
    // set it was handed. Both say "no files", so asserting that alone would
    // pass whether or not the rollback ran the check at all.
    assert!(
        error
            .to_string()
            .contains("was recorded as holding no files"),
        "refused somewhere other than the check: {error}"
    );
    assert!(!store.directory(Revision::new(3)).exists());
}

/// A generation is the whole file set, and a file set is not nothing.
/// Staging one from nothing would produce something `check` refuses, so it
/// could never be activated or recovered.
#[test]
fn a_generation_cannot_be_staged_from_nothing() {
    let (_dir, store) = store();
    let error = store
        .stage(Revision::new(1), None, &FileSet::new(), Vec::new())
        .expect_err("nothing is not a file set");
    assert!(error.to_string().contains("no files"), "{error}");
    assert!(store.revisions().is_empty());
}

/// A `.` in a path is refused, because `./node.toml` and `node.toml` are
/// two keys in a file set and one file on disk.
#[test]
fn two_names_for_one_file_are_refused() {
    let (_dir, store) = store();
    let mut set = files("one");
    set.insert(
        PathBuf::from("./node.toml"),
        (b"# a second name\n".to_vec(), Scope::Local),
    );

    let error = store
        .stage(Revision::new(1), None, &set, Vec::new())
        .expect_err("two names for one file");
    assert!(error.to_string().contains("`.` component"), "{error}");
    assert!(!store.directory(Revision::new(1)).exists());
}

/// Deletions are recorded, because an absent file is otherwise the same as
/// one that failed to copy.
#[test]
fn a_generation_records_what_the_parent_had_and_it_does_not() {
    let (_dir, store) = store();
    make(&store, 1);

    let gone = vec![PathBuf::from("zones/old.example/zone.toml")];
    let staged = store
        .stage(
            Revision::new(2),
            Some(Revision::new(1)),
            &files("two"),
            gone.clone(),
        )
        .unwrap();
    assert_eq!(staged.generation().deletions, gone);
    assert_eq!(staged.generation().parent_revision, Some(Revision::new(1)));
}

/// The catalog record goes into the record and reads back. A record of an older build reads with
/// none, an empty one writes no field, and a digest that is not 32 octets does not read. Break: the
/// digest read with no check of its length.
#[test]
fn a_generation_keeps_its_catalogs() {
    let generation = ConfigGeneration {
        revision: Revision::new(2),
        parent_revision: Some(Revision::new(1)),
        manifest: Vec::new(),
        deletions: Vec::new(),
        journals: Vec::new(),
        unmarked: Vec::new(),
        thaws: Vec::new(),
        moves: Vec::new(),
        catalogs: Catalogs {
            members: vec![CatalogMembers {
                zone: "catalog-test".into(),
                digest: [44; 32],
            }],
            sync: Some(SyncRecord {
                zone: "catalog-test".into(),
                serial: Serial::new(9),
                new_names: 3,
            }),
        },
        nonce: None,
    };
    let text = String::from_utf8(generation.to_bytes().unwrap()).unwrap();
    assert_eq!(
        ConfigGeneration::from_bytes(text.as_bytes()).unwrap(),
        generation
    );
    assert_eq!(
        generation.catalogs.last_sync("catalog-test"),
        Some([44; 32])
    );
    assert_eq!(generation.catalogs.last_sync("catalog-other"), None);
    let older = "revision = 1\nmanifest = []\ndeletions = []\n";
    assert!(
        ConfigGeneration::from_bytes(older.as_bytes())
            .unwrap()
            .catalogs
            .is_empty()
    );
    let empty = ConfigGeneration {
        catalogs: Catalogs::default(),
        ..generation.clone()
    };
    let written = String::from_utf8(empty.to_bytes().unwrap()).unwrap();
    assert!(!written.contains("catalogs"), "{written}");

    let whole = format!("[{}]", ["44"; 32].join(", "));
    assert!(text.contains(&whole), "{whole} in {text}");
    for bad in [
        format!("[{}]", ["44"; 31].join(", ")),
        format!("[{}]", ["44"; 33].join(", ")),
    ] {
        let changed = text.replacen(&whole, &bad, 1);
        assert!(
            ConfigGeneration::from_bytes(changed.as_bytes()).is_err(),
            "{bad} read in place of {whole}"
        );
    }
}

/// The pointer as a report reads it: a pipe in its place, also behind a link, holds no reader, and a
/// file past the bound is not read whole. The start follows a link to a file and takes a longer
/// file, and the report follows the link too. Breaks: a plain read in the report, no bound, the
/// bound of the report in the start.
#[cfg(unix)]
#[test]
fn a_report_reads_the_pointer_with_a_bound_and_the_start_as_it_is() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join(DIRECTORY);
    std::fs::create_dir_all(&root).unwrap();
    let pointer = root.join(POINTER);
    let reported = || {
        let (sent, got) = std::sync::mpsc::channel();
        let state = dir.path().to_path_buf();
        std::thread::spawn(move || {
            let _ = sent.send(Generations::new(&state).current_for_report());
        });
        got.recv_timeout(std::time::Duration::from_secs(10))
            .expect("the read waited")
    };
    let started = || Generations::new(dir.path()).current();
    assert_eq!(reported().unwrap(), None);

    let pipe = root.join("pipe");
    let made = std::process::Command::new("mkfifo")
        .arg(&pipe)
        .status()
        .expect("mkfifo runs on every Unix");
    assert!(made.success(), "mkfifo said {made}");
    std::os::unix::fs::symlink("pipe", &pointer).unwrap();
    let error = reported().expect_err("a pipe behind a link").to_string();
    assert!(error.contains("not a regular file"), "{error}");
    std::fs::remove_file(&pointer).unwrap();
    std::fs::rename(&pipe, &pointer).unwrap();
    let error = reported().expect_err("a pipe").to_string();
    assert!(error.contains("not a regular file"), "{error}");
    std::fs::remove_file(&pointer).unwrap();

    std::fs::write(root.join("other"), format!("3{}", " ".repeat(1023))).unwrap();
    std::os::unix::fs::symlink("other", &pointer).unwrap();
    assert_eq!(started().unwrap(), Some(Revision::new(3)));
    assert_eq!(reported().unwrap(), Some(Revision::new(3)));
    std::fs::write(root.join("other"), format!("3{}", " ".repeat(1024))).unwrap();
    assert_eq!(started().unwrap(), Some(Revision::new(3)));
    let error = reported().expect_err("too large").to_string();
    assert!(error.contains("more than 1024 bytes"), "{error}");
}

/// A discard whose rename worked and whose flush failed is an error, and the same call again is one
/// too while the flush fails: a power cut at that point brings the name back. The call that says
/// `Ok` flushed the store after the rename, and it deletes what the first one moved aside. A name
/// that was never there is flushed too. Breaks: `Ok` for a name that is not there with no flush; the
/// moved directory deleted before the flush.
#[test]
fn a_discard_says_ok_only_once_the_name_is_gone_for_good() {
    let (_dir, store) = store();
    make(&store, 1);
    store
        .stage(
            Revision::new(2),
            Some(Revision::new(1)),
            &files("2"),
            Vec::new(),
        )
        .unwrap();
    let name = |revision: u64| std::ffi::OsString::from(revision.to_string());
    assert_eq!(
        store.directory(Revision::new(2)).file_name(),
        Some(name(2).as_os_str())
    );
    let durable = || DISCARD_SYNCS.with_borrow(|syncs| syncs.as_ref().unwrap().durable.clone());
    let before = vec![name(1), name(2)];
    DISCARD_SYNCS.set(Some(hooks::Syncs {
        fails: 2,
        durable: before.clone(),
    }));
    let aside = store.root.join(format!("{STAGING_PREFIX}discard.2"));
    for call in 1..=2 {
        store.discard(Revision::new(2)).unwrap_err();
        assert_eq!(durable(), before, "call {call}: a power cut brings it back");
        assert!(aside.join("node.toml").exists(), "call {call}");
    }
    store.discard(Revision::new(2)).unwrap();
    assert!(durable().contains(&name(1)) && !durable().contains(&name(2)));
    assert!(!aside.exists());
    DISCARD_SYNCS.set(Some(hooks::Syncs {
        fails: 1,
        durable: Vec::new(),
    }));
    store.discard(Revision::new(9)).unwrap_err();
    store.discard(Revision::new(9)).unwrap();
    assert!(durable().contains(&name(1)));
    DISCARD_SYNCS.set(None);
}

/// A generation that the disk holds whole is whole. A fault that a read proves is a conflict: a
/// directory or a file that is not there, another content of the same length, another length, a
/// link, a directory in the place of a file, and a file that nothing recorded. Break: a file
/// that nothing recorded proves nothing.
#[test]
fn a_fault_that_a_read_proves_is_a_conflict() {
    type Fault = (&'static str, fn(&Path));
    let faults: [Fault; 8] = [
        ("no directory", |at| std::fs::remove_dir_all(at).unwrap()),
        ("a file for the directory", |at| {
            std::fs::remove_dir_all(at).unwrap();
            std::fs::write(at, b"").unwrap();
        }),
        ("no file", |at| {
            std::fs::remove_file(at.join("node.toml")).unwrap();
        }),
        ("another content", |at| {
            let mut text = std::fs::read(at.join("node.toml")).unwrap();
            text[0] ^= 1;
            std::fs::write(at.join("node.toml"), text).unwrap();
        }),
        ("a longer file", |at| {
            std::fs::write(at.join("node.toml"), [b'#'; 100]).unwrap();
        }),
        ("a shorter file", |at| {
            std::fs::write(at.join("node.toml"), b"#").unwrap();
        }),
        ("a directory for a file", |at| {
            std::fs::remove_file(at.join("node.toml")).unwrap();
            std::fs::create_dir(at.join("node.toml")).unwrap();
        }),
        ("a file that nothing recorded", |at| {
            std::fs::write(at.join("extra.toml"), b"").unwrap();
        }),
    ];
    for (fault, damage) in faults {
        let (_dir, store) = store();
        let made = make(&store, 2);
        assert!(matches!(store.judge(&made[1]), Judged::Whole), "{fault}");
        damage(&store.directory(Revision::new(2)));
        let Judged::Conflict(error) = store.judge(&made[1]) else {
            panic!("no conflict: {fault}");
        };
        let directory = store.directory(Revision::new(2));
        assert!(error.file.starts_with(&directory), "{fault}: {error:?}");
    }
}

/// A read that fails proves nothing, and neither does a store that is not there. A second file with
/// a proven fault decides, whatever the first one does. Breaks: an error of a read counts
/// as a conflict; the first error of the check decides; no look at the store.
#[cfg(unix)]
#[test]
fn a_fault_that_no_read_proves_is_no_conflict() {
    use std::os::unix::fs::PermissionsExt as _;
    let (dir, store) = store();
    let made = make(&store, 1);
    let at = store.directory(Revision::new(1));
    let mode = |path: &Path, mode| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    mode(&at.join("node.toml"), 0o000);
    // Running as root reads it anyway, and then this case proves nothing.
    if std::fs::read(at.join("node.toml")).is_err() {
        let Judged::Unread(error) = store.judge(&made[0]) else {
            panic!("a read that fails proved something");
        };
        assert_eq!(error.file, at.join("node.toml"), "{error:?}");
        std::fs::remove_file(at.join("server.toml")).unwrap();
        let judged = store.judge(&made[0]);
        assert!(matches!(judged, Judged::Conflict(_)), "{judged:?}");
    }
    mode(&at.join("node.toml"), 0o600);
    std::fs::rename(dir.path().join(DIRECTORY), dir.path().join("elsewhere")).unwrap();
    let judged = store.judge(&made[0]);
    assert!(matches!(judged, Judged::Unread(_)), "{judged:?}");
}

/// A record that does not read says where, and quotes no line of itself: a line names a file of the
/// configuration, and the words reach an account that can be one who cannot view that file. Break: give the
/// words of the parser.
#[test]
fn a_record_that_does_not_read_quotes_no_line() {
    for text in [
        "revision = 1\npath = \"zones/secret/zone.toml\n",
        "revision = \"zones/secret\"\n",
    ] {
        let refused = ConfigGeneration::from_bytes(text.as_bytes()).unwrap_err();
        assert!(refused.problem.contains("line "), "{refused}");
        assert!(!refused.problem.contains("secret"), "{refused}");
    }
}
