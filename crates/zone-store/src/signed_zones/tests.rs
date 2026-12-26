//! The files of the signed version of a zone: the two steps, the syncs, the faults and the cuts.

use std::cell::RefCell;
use std::collections::HashMap;
use std::os::unix::fs::MetadataExt as _;
use std::rc::Rc;

use dns_proto::{
    Algorithm, Class, Dnskey, DnskeyFlags, RData, Record, RecordType, Rrsig, Serial, Ttl,
};
use rustix::io::Errno;
use zone::Zone;
use zone::signed_file::{Base, Change, Denial, Policy};

use super::*;
use crate::place::hooks::{
    BENEATH, BODIES, EXCLUSIVE, FAIL, FAIL_SYNC_OF, Fail, LOOK, NO_EXCLUSIVE, NoExclusive, OPENED,
    SYNCED,
};

mod probe;

pub(super) fn id() -> ZoneId {
    ZoneId::new("corp").unwrap()
}

pub(super) fn apex() -> Name<'static> {
    Name::from_text("corp.test").unwrap()
}

/// The signed zone at the source serial `source` and the served serial `served`. The source serial
/// is in no record that the version serves, so two of them with one served serial give one digest.
fn version(source: u32, served: u32) -> Zone {
    let text = format!(
        "$TTL 300\n@ IN SOA ns admin {source} 3600 600 604800 300\n@ IN NS ns\n\
         ns IN A 192.0.2.1\n"
    );
    let zone = Zone::read(id(), apex(), &text).unwrap();
    let mut soa = zone
        .holds()
        .find(|record| record.record_type() == RecordType::SOA)
        .unwrap()
        .clone();
    let RData::Soa(fields) = &mut soa.rdata else {
        panic!("no SOA");
    };
    fields.serial = Serial::new(served);
    let key = Dnskey::new(
        DnskeyFlags::new(257),
        Dnskey::PROTOCOL,
        Algorithm::ECDSAP256SHA256,
        vec![1; 64],
    );
    let signature = Rrsig::new(
        RecordType::SOA,
        Algorithm::ECDSAP256SHA256,
        2,
        300,
        2_000_000_000,
        1_900_000_000,
        key.key_tag(),
        apex(),
        vec![2; 64],
    );
    let record = |ttl, rdata| Record::new(apex(), Class::IN, Ttl::new(ttl).unwrap(), rdata);
    let tag = key.key_tag();
    let mut overlay = vec![
        record(3_600, RData::Dnskey(key)),
        record(300, RData::Rrsig(signature)),
    ];
    overlay.extend(zone::fixtures::signed_chain(&zone, tag, 2));
    zone.with_signed(soa, overlay).unwrap()
}

pub(super) fn made() -> Made {
    Made {
        key: [3; 32],
        policy: Policy {
            algorithm: Algorithm::ECDSAP256SHA256,
            split_keys: false,
            denial: Denial::Nsec,
            signature_days: 30,
        },
        base: Base::NoRow,
        change: Change::Renewal,
    }
}

pub(super) fn encoded(source: u32, served: u32) -> Encoded {
    Encoded::of(&version(source, served)).unwrap()
}

/// `signed.next` of the version written under `root`.
pub(super) fn prepared(root: &Path, source: u32, served: u32) -> Header {
    prepare(root, &id(), &encoded(source, served), &made()).unwrap()
}

/// The version written and committed under `root`.
fn committed(root: &Path, source: u32, served: u32) -> Header {
    let header = prepared(root, source, served);
    settle(root, &id(), &apex(), &header).unwrap();
    header
}

pub(super) fn file(root: &Path, name: &str) -> PathBuf {
    root.join("zones/corp").join(name)
}

pub(super) fn header_at(root: &Path, which: Which) -> Option<Header> {
    read(root, &id(), &apex(), which)
        .unwrap()
        .map(|file| file.header().clone())
}

/// The names in the directory of the zone, with the octets of each file.
pub(super) fn held(root: &Path) -> Vec<(String, Vec<u8>)> {
    let Ok(entries) = std::fs::read_dir(root.join("zones/corp")) else {
        return Vec::new();
    };
    let mut held: Vec<_> = entries
        .map(|entry| {
            let entry = entry.unwrap();
            let name = entry.file_name().into_string().unwrap();
            let is_file = entry.file_type().unwrap().is_file();
            let octets = match is_file {
                true => std::fs::read(entry.path()).unwrap(),
                false => Vec::new(),
            };
            (name, octets)
        })
        .collect();
    held.sort();
    held
}

fn damage(path: &Path) {
    let mut octets = std::fs::read(path).unwrap();
    *octets.last_mut().unwrap() ^= 1;
    std::fs::write(path, octets).unwrap();
}

#[test]
fn a_prepared_version_is_settled_once_and_stands_after() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let header = prepared(root, 5, 100);
    assert_eq!(header.version().serial.value(), 100);
    assert_eq!(header_at(root, Which::Next), Some(header.clone()));
    assert_eq!(header_at(root, Which::Committed), None);
    assert_eq!(
        read_header(root, &id(), Which::Next).unwrap(),
        Some(header.clone())
    );

    let settled = settle(root, &id(), &apex(), &header).unwrap();
    let Settled::Renamed(read) = settled else {
        panic!("{settled:?}");
    };
    assert_eq!(*read.header(), header);
    assert!(read.onto(version(5, 1)).is_ok());
    assert_eq!(header_at(root, Which::Next), None);
    assert_eq!(header_at(root, Which::Committed), Some(header.clone()));

    // The second run proves the committed file and syncs each name on the way to it.
    let synced = Rc::new(RefCell::new(Vec::new()));
    let seen = Rc::clone(&synced);
    SYNCED.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |path: &Path| {
            seen.borrow_mut().push(path.to_owned());
        }));
    });
    let settled = settle(root, &id(), &apex(), &header).unwrap();
    SYNCED.with(|hook| hook.borrow_mut().take());
    assert!(matches!(settled, Settled::Already(_)), "{settled:?}");
    assert_eq!(
        *synced.borrow(),
        [
            root.join("zones/corp"),
            root.join("zones"),
            root.to_path_buf()
        ]
    );
}

#[test]
fn a_prepare_never_writes_over_a_prepared_version() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let header = prepared(root, 5, 100);
    let before = held(root);
    let refused = prepare(root, &id(), &encoded(6, 101), &made()).unwrap_err();
    let PrepareError::NextStands(Some(stands)) = refused else {
        panic!("{refused}");
    };
    assert_eq!(*stands, header);
    assert_eq!(held(root), before);
    // One that does not read stands too.
    std::fs::write(file(root, NEXT), "junk").unwrap();
    let refused = prepare(root, &id(), &encoded(6, 101), &made()).unwrap_err();
    assert!(
        matches!(refused, PrepareError::NextStands(None)),
        "{refused}"
    );
    assert_eq!(std::fs::read(file(root, NEXT)).unwrap(), b"junk");
}

#[test]
fn a_settle_of_another_header_moves_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    committed(root, 5, 100);
    prepared(root, 6, 101);
    let before = held(root);
    let elsewhere = tempfile::tempdir().unwrap();
    let other = prepared(elsewhere.path(), 7, 102);
    assert!(matches!(
        settle(root, &id(), &apex(), &other),
        Err(SettleError::NoCandidate)
    ));
    assert_eq!(held(root), before);
    // A zone with no directory has no candidate, and gets none.
    let none = tempfile::tempdir().unwrap();
    assert!(matches!(
        settle(none.path(), &id(), &apex(), &other),
        Err(SettleError::NoCandidate)
    ));
    assert!(std::fs::read_dir(none.path()).unwrap().next().is_none());
}

/// Two files with one served serial and one digest, from two sources: the header names the one.
#[test]
fn two_files_of_one_serial_and_one_digest_are_told_apart_by_their_header() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let first = committed(root, 5, 100);
    let second = prepared(root, 6, 100);
    assert_eq!(first.version(), second.version());
    assert_ne!(first.source(), second.source());

    let settled = settle(root, &id(), &apex(), &first).unwrap();
    assert!(matches!(settled, Settled::Already(_)), "{settled:?}");
    assert_eq!(header_at(root, Which::Next), Some(second.clone()));

    let settled = settle(root, &id(), &apex(), &second).unwrap();
    assert!(matches!(settled, Settled::Renamed(_)), "{settled:?}");
    assert_eq!(header_at(root, Which::Committed), Some(second));
}

/// The header of a damaged file names the candidate still: the body decides, and the file at the
/// other name is judged all the same.
#[test]
fn a_damaged_file_at_one_name_loses_nothing_at_the_other() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let first = committed(root, 5, 100);
    let second = prepared(root, 6, 101);
    damage(&file(root, NEXT));
    assert_eq!(
        read_header(root, &id(), Which::Next).unwrap(),
        Some(second.clone())
    );
    let before = held(root);
    assert!(matches!(
        settle(root, &id(), &apex(), &second),
        Err(SettleError::NoCandidate)
    ));
    assert_eq!(held(root), before);
    let unread = read(root, &id(), &apex(), Which::Next).unwrap_err();
    assert_eq!(unread.class(), FailureClass::Damaged, "{unread}");
    assert!(unread.to_string().contains(NEXT), "{unread}");
    let settled = settle(root, &id(), &apex(), &first).unwrap();
    assert!(matches!(settled, Settled::Already(_)), "{settled:?}");

    // And the other way round.
    std::fs::remove_file(file(root, NEXT)).unwrap();
    let second = prepared(root, 6, 101);
    damage(&file(root, COMMITTED));
    let settled = settle(root, &id(), &apex(), &second).unwrap();
    assert!(matches!(settled, Settled::Renamed(_)), "{settled:?}");
}

/// A file that does not read now can be the candidate, unless the other name has it.
#[test]
fn a_file_that_cannot_be_read_now_is_no_proof_that_there_is_no_candidate() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let first = committed(root, 5, 100);
    let second = prepared(root, 6, 101);
    let kept = dir.path().join("kept");
    std::fs::rename(file(root, NEXT), &kept).unwrap();
    std::os::unix::fs::symlink(&kept, file(root, NEXT)).unwrap();
    let refused = settle(root, &id(), &apex(), &second).unwrap_err();
    assert!(
        matches!(
            refused,
            SettleError::Unread(SignedUnread::Place(PlaceError::Link(_)))
        ),
        "{refused}"
    );
    let settled = settle(root, &id(), &apex(), &first).unwrap();
    assert!(matches!(settled, Settled::Already(_)), "{settled:?}");
}

#[test]
fn a_file_swapped_while_it_is_proved_is_not_renamed() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let header = prepared(root, 5, 100);
    let next = file(root, NEXT);
    OPENED.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            std::fs::remove_file(&next).unwrap();
            std::fs::write(&next, "another").unwrap();
        }));
    });
    let refused = settle(root, &id(), &apex(), &header).unwrap_err();
    assert!(
        matches!(refused, SettleError::Place(PlaceError::Changed(_))),
        "{refused}"
    );
    assert!(!file(root, COMMITTED).exists());
}

/// A link, a directory and a pipe at each name, and at the destination of a rename.
#[test]
fn no_link_directory_or_pipe_at_a_name_is_read_or_written_over() {
    for kind in ["link", "directory", "pipe"] {
        for name in [NEXT, COMMITTED] {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path();
            let header = prepared(root, 5, 100);
            let kept = dir.path().join("kept");
            std::fs::copy(file(root, NEXT), &kept).unwrap();
            if name == NEXT {
                std::fs::remove_file(file(root, NEXT)).unwrap();
            }
            let at = file(root, name);
            match kind {
                "link" => std::os::unix::fs::symlink(&kept, &at).unwrap(),
                "directory" => std::fs::create_dir(&at).unwrap(),
                _ => assert!(
                    std::process::Command::new("mkfifo")
                        .arg(&at)
                        .status()
                        .unwrap()
                        .success()
                ),
            }
            let unread = read(
                root,
                &id(),
                &apex(),
                match name {
                    NEXT => Which::Next,
                    _ => Which::Committed,
                },
            )
            .unwrap_err();
            assert_eq!(unread.class(), FailureClass::Temporary, "{kind} {name}");
            let refused = settle(root, &id(), &apex(), &header).unwrap_err();
            assert!(
                !matches!(refused, SettleError::NoCandidate),
                "{kind} {name}: {refused}"
            );
            let looked = std::fs::symlink_metadata(&at).unwrap();
            assert!(!looked.is_file(), "{kind} {name}: written over");
            if name == NEXT {
                let refused = prepare(root, &id(), &encoded(6, 101), &made()).unwrap_err();
                assert!(
                    matches!(refused, PrepareError::NextStands(None)),
                    "{refused}"
                );
                assert!(set_aside(root, &id(), Which::Next).is_err(), "{kind}");
            }
        }
    }
    // The directory of the zone as a link.
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("zones")).unwrap();
    std::fs::create_dir(root.join("elsewhere")).unwrap();
    std::os::unix::fs::symlink(root.join("elsewhere"), root.join("zones/corp")).unwrap();
    let refused = prepare(root, &id(), &encoded(5, 100), &made()).unwrap_err();
    assert!(
        matches!(refused, PrepareError::Place(PlaceError::DirectoryLink(_))),
        "{refused}"
    );
    assert!(
        std::fs::read_dir(root.join("elsewhere"))
            .unwrap()
            .next()
            .is_none()
    );
}

/// A mount at the directory of the zone or at a file of it, which the open names as `EXDEV`.
#[test]
fn no_mount_is_crossed_at_the_directory_or_at_a_file() {
    let mount = |name: &str| {
        BENEATH.with(|next| *next.borrow_mut() = Some((name.to_owned(), Errno::XDEV)));
    };
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let first = committed(root, 5, 100);
    let second = prepared(root, 6, 101);
    let before = held(root);

    mount("corp");
    let refused = settle(root, &id(), &apex(), &second).unwrap_err();
    assert!(
        matches!(refused, SettleError::Place(PlaceError::MountPoint(_))),
        "{refused}"
    );
    // At the destination of the rename.
    mount(COMMITTED);
    let refused = settle(root, &id(), &apex(), &second).unwrap_err();
    assert!(
        matches!(refused, SettleError::Place(PlaceError::MountPoint(_))),
        "{refused}"
    );
    // At the candidate.
    mount(NEXT);
    let refused = settle(root, &id(), &apex(), &second).unwrap_err();
    assert!(
        matches!(
            refused,
            SettleError::Unread(SignedUnread::Place(PlaceError::MountPoint(_)))
        ),
        "{refused}"
    );
    mount(COMMITTED);
    let unread = read(root, &id(), &apex(), Which::Committed).unwrap_err();
    assert_eq!(unread.class(), FailureClass::Temporary, "{unread}");
    mount("corp");
    assert!(remove(root, &id()).is_err());
    assert_eq!(held(root), before);
    assert_eq!(header_at(root, Which::Committed), Some(first));
}

/// The same with a mount of the kernel, which needs root: `TADORU_MOUNTED_ROOT` names a state root
/// whose `zones/corp` is a bind mount.
#[test]
#[ignore = "needs a bind mount that root made"]
fn a_real_mount_at_the_directory_of_a_zone_is_not_crossed() {
    let root = std::env::var_os("TADORU_MOUNTED_ROOT").expect("TADORU_MOUNTED_ROOT");
    let refused = prepare(Path::new(&root), &id(), &encoded(5, 100), &made()).unwrap_err();
    assert!(
        matches!(refused, PrepareError::Place(PlaceError::MountPoint(_))),
        "{refused}"
    );
}

#[test]
fn a_system_with_no_openat2_writes_nothing() {
    let none = || {
        BENEATH.with(|next| *next.borrow_mut() = Some((String::from("."), Errno::NOSYS)));
    };
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    assert!(can_replace(root).is_ok());
    none();
    assert!(matches!(can_replace(root), Err(PlaceError::NoBeneath(_))));
    none();
    let refused = prepare(root, &id(), &encoded(5, 100), &made()).unwrap_err();
    assert!(matches!(refused, PrepareError::NoSafeReplace), "{refused}");
    assert!(std::fs::read_dir(root).unwrap().next().is_none());
    let header = prepared(root, 5, 100);
    let before = held(root);
    none();
    let refused = settle(root, &id(), &apex(), &header).unwrap_err();
    assert!(matches!(refused, SettleError::NoSafeReplace), "{refused}");
    assert_eq!(held(root), before);
}

#[test]
fn a_version_is_discarded_set_aside_and_removed() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    assert!(!discard_next(root, &id()).unwrap());
    assert!(!set_aside(root, &id(), Which::Committed).unwrap());
    assert!(!set_aside_foreign(root, &id()).unwrap());
    assert!(!remove(root, &id()).unwrap());

    committed(root, 5, 100);
    prepared(root, 6, 101);
    assert!(discard_next(root, &id()).unwrap());
    assert_eq!(held(root).len(), 1);

    let committed_octets = std::fs::read(file(root, COMMITTED)).unwrap();
    std::fs::write(file(root, DAMAGED), "older").unwrap();
    assert!(set_aside(root, &id(), Which::Committed).unwrap());
    assert_eq!(
        std::fs::read(file(root, DAMAGED)).unwrap(),
        committed_octets
    );

    prepared(root, 6, 101);
    assert!(set_aside_foreign(root, &id()).unwrap());
    assert!(file(root, FOREIGN).exists() && !file(root, NEXT).exists());

    committed(root, 5, 100);
    prepared(root, 6, 101);
    assert!(remove(root, &id()).unwrap());
    let left: Vec<String> = held(root).into_iter().map(|(name, _)| name).collect();
    assert_eq!(left, [FOREIGN, DAMAGED]);
    assert!(!remove(root, &id()).unwrap());
}

/// A removal that stops after its first file leaves the committed version, never the other alone.
#[test]
fn a_removal_deletes_the_waiting_version_first() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let first = committed(root, 5, 100);
    prepared(root, 6, 101);
    FAIL.with(|next| *next.borrow_mut() = Some(Fail::Sync));
    assert!(remove(root, &id()).is_err());
    assert_eq!(header_at(root, Which::Committed), Some(first));
    assert_eq!(header_at(root, Which::Next), None);
}

/// Each file of a zone has its own temporary files, and each store deletes its own.
#[test]
fn each_store_deletes_its_own_temporary_files() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    committed(root, 5, 100);
    let own = temporary_name();
    let others = [".secondary.zone.1.2.tmp", ".secondary.checked.1.2.tmp"];
    let kept = [
        ".signed.next.x.2.tmp",
        ".signed.next.1.tmp",
        "signed.next.1.2.tmp",
    ];
    for name in others.iter().chain(&kept).copied().chain([own.as_str()]) {
        std::fs::write(file(root, name), "stray").unwrap();
    }
    assert_eq!(
        remove_strays(root, &id()).unwrap(),
        std::slice::from_ref(&own)
    );
    for name in others.iter().chain(&kept) {
        assert!(file(root, name).exists(), "{name}");
    }
    std::fs::write(file(root, &own), "stray").unwrap();
    let went = crate::secondary_copies::remove_strays(root, &id()).unwrap();
    assert_eq!(went, [others[1], others[0]]);
    assert!(file(root, &own).exists() && file(root, COMMITTED).exists());
}

/// What a disk keeps over a power cut: the names of a directory as they were at its last sync,
/// and the octets of a file as they were at its last sync.
#[derive(Default)]
pub(super) struct Disk {
    directories: HashMap<PathBuf, Vec<(String, bool, u64)>>,
    files: HashMap<u64, Vec<u8>>,
}

impl Disk {
    fn synced(&mut self, path: &Path) {
        let Ok(looked) = std::fs::metadata(path) else {
            return;
        };
        if !looked.is_dir() {
            self.files
                .insert(looked.ino(), std::fs::read(path).unwrap());
            return;
        }
        let names = std::fs::read_dir(path)
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                let looked = entry.metadata().unwrap();
                let name = entry.file_name().into_string().unwrap();
                (name, looked.is_dir(), looked.ino())
            })
            .collect();
        self.directories.insert(path.to_owned(), names);
    }

    /// A disk whose tree under `root` is durable as it is, which then records each sync.
    pub(super) fn watch(root: &Path) -> Rc<RefCell<Disk>> {
        Self::watch_failing(root, None)
    }

    /// [`Disk::watch`], where the sync of a directory after `failing` others fails.
    fn watch_failing(root: &Path, failing: Option<usize>) -> Rc<RefCell<Disk>> {
        fn all(disk: &mut Disk, directory: &Path) {
            disk.synced(directory);
            for entry in std::fs::read_dir(directory).unwrap() {
                let path = entry.unwrap().path();
                match path.is_dir() {
                    true => all(disk, &path),
                    false => disk.synced(&path),
                }
            }
        }
        let mut disk = Disk::default();
        all(&mut disk, root);
        let disk = Rc::new(RefCell::new(disk));
        let seen = Rc::clone(&disk);
        let arm = || FAIL.with(|next| *next.borrow_mut() = Some(Fail::Sync));
        if failing == Some(0) {
            arm();
        }
        let mut synced = 0;
        SYNCED.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move |path: &Path| {
                seen.borrow_mut().synced(path);
                synced += 1;
                if failing == Some(synced) {
                    arm();
                }
            }));
        });
        disk
    }

    /// What is left of the tree under `root` after a power cut, in a new directory.
    pub(super) fn cut(&self, root: &Path) -> tempfile::TempDir {
        fn rebuild(disk: &Disk, from: &Path, to: &Path) {
            for (name, is_directory, inode) in disk.directories.get(from).into_iter().flatten() {
                if *is_directory {
                    std::fs::create_dir(to.join(name)).unwrap();
                    rebuild(disk, &from.join(name), &to.join(name));
                } else {
                    let octets = disk.files.get(inode).cloned().unwrap_or_default();
                    std::fs::write(to.join(name), octets).unwrap();
                }
            }
        }
        let after = tempfile::tempdir().unwrap();
        rebuild(self, root, after.path());
        after
    }
}

/// A step that a fault stops, at or after each point where the two steps change the disk.
#[derive(Debug, Clone, Copy)]
enum Fault {
    Step(Fail),
    SyncOfZone,
    SyncOfZones,
    SyncOfRoot,
}

const FAULTS: [Fault; 7] = [
    Fault::Step(Fail::Write),
    Fault::Step(Fail::FileSync),
    Fault::Step(Fail::Rename),
    Fault::Step(Fail::Sync),
    Fault::SyncOfZone,
    Fault::SyncOfZones,
    Fault::SyncOfRoot,
];

impl Fault {
    fn arm(self, root: &Path) {
        let of = |path: PathBuf| FAIL_SYNC_OF.with(|next| *next.borrow_mut() = Some(path));
        match self {
            Self::Step(step) => FAIL.with(|next| *next.borrow_mut() = Some(step)),
            Self::SyncOfZone => of(root.join("zones/corp")),
            Self::SyncOfZones => of(root.join("zones")),
            Self::SyncOfRoot => of(root.to_path_buf()),
        }
    }
}

fn disarm() {
    FAIL.with(|next| next.borrow_mut().take());
    FAIL_SYNC_OF.with(|next| next.borrow_mut().take());
}

/// A fault in `prepare`, a run again in the same process, the fact that commits, and a power cut:
/// the candidate is there. Also where the directory of the zone was not there before, whose name a
/// failed sync left with no promise.
#[test]
fn a_candidate_survives_a_cut_after_a_prepare_that_was_run_again() {
    for first_version in [false, true] {
        for fault in FAULTS {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path();
            let old = first_version.then(|| committed(root, 5, 100));
            let disk = Disk::watch(root);
            fault.arm(root);
            let header = match prepare(root, &id(), &encoded(6, 101), &made()) {
                Ok(header) => header,
                Err(_) => {
                    discard_next(root, &id()).unwrap();
                    prepared(root, 6, 101)
                }
            };
            disarm();
            let after = disk.borrow().cut(root);
            SYNCED.with(|hook| hook.borrow_mut().take());
            let context = format!("{fault:?}, over a version: {first_version}");
            assert_eq!(
                header_at(after.path(), Which::Next),
                Some(header),
                "{context}"
            );
            assert_eq!(header_at(after.path(), Which::Committed), old, "{context}");
        }
    }
}

/// A fault in `settle`: the candidate is at one of the two names after a power cut at once, and
/// after a run again it is committed, on the disk too.
#[test]
fn a_candidate_survives_a_cut_at_each_step_of_a_settle() {
    for fault in FAULTS {
        for run_again in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path();
            committed(root, 5, 100);
            let disk = Disk::watch(root);
            let header = prepared(root, 6, 101);
            fault.arm(root);
            let settled = settle(root, &id(), &apex(), &header);
            disarm();
            let context = format!("{fault:?}, run again: {run_again}: {settled:?}");
            // A settle writes no file, so no fault of a write or of a file sync stops it. A sync
            // of a directory that failed after the rename is an error all the same.
            match fault {
                Fault::Step(Fail::Write | Fail::FileSync) => assert!(settled.is_ok(), "{context}"),
                _ => assert!(matches!(settled, Err(SettleError::Place(_))), "{context}"),
            }
            if run_again {
                let again = settle(root, &id(), &apex(), &header).unwrap();
                match fault {
                    Fault::Step(Fail::Rename) => {
                        assert!(matches!(again, Settled::Renamed(_)), "{context}: {again:?}");
                    }
                    _ => assert!(matches!(again, Settled::Already(_)), "{context}: {again:?}"),
                }
            }
            let after = disk.borrow().cut(root);
            SYNCED.with(|hook| hook.borrow_mut().take());
            if run_again {
                assert_eq!(
                    header_at(after.path(), Which::Committed),
                    Some(header.clone()),
                    "{context}"
                );
                assert_eq!(header_at(after.path(), Which::Next), None, "{context}");
            }
            let found = settle(after.path(), &id(), &apex(), &header);
            assert!(found.is_ok(), "{context}: {found:?}");
        }
    }
}

/// Each removal and each move holds after a power cut once it said so, also where a sync failed
/// and the call ran again.
#[test]
fn a_removal_and_a_move_hold_after_a_cut() {
    type Step = fn(&Path) -> Result<(), PlaceError>;
    let steps: [(&str, Step, &[&str]); 5] = [
        (
            "discard_next",
            |root| discard_next(root, &id()).map(drop),
            &[".signed.next.1.2.tmp", COMMITTED],
        ),
        (
            "set_aside",
            |root| set_aside(root, &id(), Which::Committed).map(drop),
            &[".signed.next.1.2.tmp", NEXT, DAMAGED],
        ),
        (
            "set_aside_foreign",
            |root| set_aside_foreign(root, &id()).map(drop),
            &[".signed.next.1.2.tmp", FOREIGN, COMMITTED],
        ),
        (
            "remove",
            |root| remove(root, &id()).map(drop),
            &[".signed.next.1.2.tmp"],
        ),
        (
            "remove_strays",
            |root| remove_strays(root, &id()).map(drop),
            &[NEXT, COMMITTED],
        ),
    ];
    for (step, run, left) in steps {
        // The sync that fails: none, the first one, the second one.
        for failing in [None, Some(0), Some(1)] {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path();
            committed(root, 5, 100);
            prepared(root, 6, 101);
            std::fs::write(file(root, ".signed.next.1.2.tmp"), "stray").unwrap();
            let disk = Disk::watch_failing(root, failing);
            let ran = run(root);
            disarm();
            assert!(failing != Some(0) || ran.is_err(), "{step} {failing:?}");
            if ran.is_err() {
                run(root).unwrap();
            }
            let after = disk.borrow().cut(root);
            SYNCED.with(|hook| hook.borrow_mut().take());
            let names: Vec<String> = held(after.path())
                .into_iter()
                .map(|(name, _)| name)
                .collect();
            let mut expected = left.to_vec();
            expected.sort_unstable();
            assert_eq!(names, expected, "{step} {failing:?}");
        }
    }
}

/// A look that fails says nothing about the name, so the version that stands there stays.
#[test]
fn a_look_that_fails_is_not_an_absent_version() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    prepared(root, 5, 100);
    let before = held(root);
    LOOK.with(|next| *next.borrow_mut() = Some((NEXT.to_owned(), Errno::IO)));
    let refused = prepare(root, &id(), &encoded(6, 101), &made()).unwrap_err();
    assert!(
        matches!(refused, PrepareError::Place(PlaceError::Io { .. })),
        "{refused}"
    );
    assert_eq!(held(root), before);
}

#[test]
fn a_version_that_arrives_while_the_file_is_written_is_not_written_over() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let next = file(root, NEXT);
    SYNCED.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |path: &Path| {
            if path.extension().is_some_and(|extension| extension == "tmp") {
                std::fs::write(&next, "another").unwrap();
            }
        }));
    });
    let refused = prepare(root, &id(), &encoded(5, 100), &made()).unwrap_err();
    SYNCED.with(|hook| hook.borrow_mut().take());
    assert!(
        matches!(refused, PrepareError::NextStands(None)),
        "{refused}"
    );
    assert_eq!(held(root), [(NEXT.to_owned(), b"another".to_vec())]);
}

#[test]
fn a_file_system_with_no_rename_that_keeps_a_name_gets_no_version() {
    for errno in [
        Errno::INVAL,
        Errno::NOSYS,
        Errno::NOTSUP,
        Errno::OPNOTSUPP,
        Errno::PERM,
    ] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        EXCLUSIVE.with(|next| *next.borrow_mut() = Some(errno));
        let refused = prepare(root, &id(), &encoded(5, 100), &made()).unwrap_err();
        assert!(matches!(refused, PrepareError::NoSafeReplace), "{refused}");
        assert_eq!(held(root), []);
    }
}

#[test]
fn a_temporary_file_that_does_not_sync_is_not_published() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    FAIL.with(|next| *next.borrow_mut() = Some(Fail::FileSync));
    let refused = prepare(root, &id(), &encoded(5, 100), &made()).unwrap_err();
    assert!(matches!(refused, PrepareError::Place(_)), "{refused}");
    assert_eq!(held(root), []);
}

/// The committed name is looked at again after the proof, and after the rename.
#[test]
fn a_committed_name_that_is_replaced_is_not_reported_as_settled() {
    // While the committed file is proved.
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let header = committed(root, 5, 100);
    let zone = file(root, COMMITTED);
    OPENED.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            std::fs::remove_file(&zone).unwrap();
            std::fs::write(&zone, "another").unwrap();
        }));
    });
    let refused = settle(root, &id(), &apex(), &header).unwrap_err();
    assert!(
        matches!(refused, SettleError::Place(PlaceError::Changed(_))),
        "{refused}"
    );

    // After the rename.
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let header = prepared(root, 5, 100);
    let zone = file(root, COMMITTED);
    SYNCED.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |_: &Path| {
            std::fs::write(zone.with_extension("new"), "another").unwrap();
            std::fs::rename(zone.with_extension("new"), &zone).unwrap();
        }));
    });
    let refused = settle(root, &id(), &apex(), &header).unwrap_err();
    SYNCED.with(|hook| hook.borrow_mut().take());
    assert!(
        matches!(refused, SettleError::Place(PlaceError::Changed(_))),
        "{refused}"
    );
}

/// The proved file is open until its name was looked at, so no other file has its identity.
#[cfg(target_os = "linux")]
#[test]
fn the_proved_file_is_held_until_the_rename() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let first = committed(root, 5, 100);
    let second = prepared(root, 6, 101);
    let next = file(root, NEXT);
    // The first open is the candidate, and the second one is the destination of the rename.
    OPENED.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            let next = next.clone();
            OPENED.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || {
                    let held = std::fs::read_dir("/proc/self/fd")
                        .unwrap()
                        .filter_map(|entry| std::fs::read_link(entry.ok()?.path()).ok())
                        .any(|path| path == next.canonicalize().unwrap());
                    assert!(held, "the proved file is closed");
                    std::fs::remove_file(&next).unwrap();
                    std::fs::write(&next, "another").unwrap();
                }));
            });
        }));
    });
    let refused = settle(root, &id(), &apex(), &second).unwrap_err();
    assert!(
        matches!(refused, SettleError::Place(PlaceError::Changed(_))),
        "{refused}"
    );
    assert_eq!(header_at(root, Which::Committed), Some(first));
}

#[test]
fn a_file_with_another_header_is_not_decoded() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let first = committed(root, 5, 100);
    let second = prepared(root, 6, 101);
    let decoded = |header: &Header| {
        BODIES.with(|count| count.set(0));
        settle(root, &id(), &apex(), header).unwrap();
        BODIES.with(std::cell::Cell::get)
    };
    assert_eq!(decoded(&first), 1);
    assert_eq!(decoded(&second), 1);
}

/// Where two names are of one file, a rename does nothing: the first name is deleted.
#[test]
fn two_names_of_one_file_end_as_one_name() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let header = prepared(root, 5, 100);
    std::fs::hard_link(file(root, NEXT), file(root, COMMITTED)).unwrap();
    let settled = settle(root, &id(), &apex(), &header).unwrap();
    assert!(matches!(settled, Settled::Renamed(_)), "{settled:?}");
    assert_eq!(header_at(root, Which::Next), None);
    assert_eq!(header_at(root, Which::Committed), Some(header));

    std::fs::hard_link(file(root, COMMITTED), file(root, DAMAGED)).unwrap();
    assert!(set_aside(root, &id(), Which::Committed).unwrap());
    assert_eq!(header_at(root, Which::Committed), None);
    assert!(file(root, DAMAGED).exists());

    prepared(root, 6, 101);
    std::fs::hard_link(file(root, NEXT), file(root, FOREIGN)).unwrap();
    assert!(set_aside_foreign(root, &id()).unwrap());
    assert_eq!(header_at(root, Which::Next), None);
    assert!(file(root, FOREIGN).exists());
}

/// Put a link, a directory or a pipe at `at`. A link leads to `target`.
fn unexpected(kind: &str, at: &Path, target: &Path) {
    match kind {
        "link" => std::os::unix::fs::symlink(target, at).unwrap(),
        "directory" => std::fs::create_dir(at).unwrap(),
        _ => assert!(
            std::process::Command::new("mkfifo")
                .arg(at)
                .status()
                .unwrap()
                .success()
        ),
    }
}

/// Something that is no regular file in the way of a move goes to an `.aside` name, so it blocks
/// no zone.
#[test]
fn what_stands_in_the_way_of_a_move_goes_aside() {
    for kind in ["link", "directory", "pipe"] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let kept = root.join("kept");
        std::fs::write(&kept, "kept").unwrap();
        for (round, aside) in ["aside", "aside.2"].into_iter().enumerate() {
            committed(root, 5, 100);
            prepared(root, 6, 101);
            for to in [DAMAGED, FOREIGN] {
                if round > 0 {
                    std::fs::remove_file(file(root, to)).unwrap();
                }
                unexpected(kind, &file(root, to), &kept);
            }
            assert!(set_aside(root, &id(), Which::Committed).unwrap(), "{kind}");
            assert!(set_aside_foreign(root, &id()).unwrap(), "{kind}");
            for to in [DAMAGED, FOREIGN] {
                assert!(file(root, to).symlink_metadata().unwrap().is_file());
                let moved = file(root, &format!("{to}.{aside}"));
                assert!(!moved.symlink_metadata().unwrap().is_file(), "{kind} {to}");
            }
        }
        assert_eq!(std::fs::read(&kept).unwrap(), b"kept");
    }
}

/// A link, a directory or a pipe at a live name is neither deleted nor moved.
#[test]
fn what_stands_at_a_live_name_stays() {
    for kind in ["link", "directory", "pipe"] {
        for name in [NEXT, COMMITTED] {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path();
            committed(root, 5, 100);
            prepared(root, 6, 101);
            let kept = root.join("kept");
            std::fs::write(&kept, "kept").unwrap();
            std::fs::remove_file(file(root, name)).unwrap();
            unexpected(kind, &file(root, name), &kept);
            let before = held(root);
            assert!(remove(root, &id()).is_err(), "{kind} {name}");
            let which = match name {
                NEXT => Which::Next,
                _ => Which::Committed,
            };
            assert!(set_aside(root, &id(), which).is_err(), "{kind} {name}");
            if name == NEXT {
                assert!(discard_next(root, &id()).is_err(), "{kind}");
                assert!(set_aside_foreign(root, &id()).is_err(), "{kind}");
            }
            assert_eq!(held(root), before, "{kind} {name}");
        }
    }
}

/// A deletion and a move need rights on the directory alone, so a file that this user cannot
/// read goes, and one in the way of a move is replaced.
#[test]
fn a_file_that_cannot_be_read_is_deleted_and_replaced() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    committed(root, 5, 100);
    prepared(root, 6, 101);
    let closed = |name: &str| {
        let mode = std::os::unix::fs::PermissionsExt::from_mode(0o000);
        std::fs::set_permissions(file(root, name), mode).unwrap();
    };
    std::fs::write(file(root, FOREIGN), "older").unwrap();
    closed(FOREIGN);
    if std::fs::File::open(file(root, FOREIGN)).is_ok() {
        eprintln!("skipped: this user reads a file of mode 000, so it is root");
        return;
    }
    assert!(set_aside_foreign(root, &id()).unwrap());
    assert_eq!(header_at(root, Which::Next), None);

    prepared(root, 6, 101);
    closed(NEXT);
    closed(COMMITTED);
    assert!(discard_next(root, &id()).unwrap());
    let second = prepared(root, 6, 101);
    // The destination of the rename of a settle.
    assert!(matches!(
        settle(root, &id(), &apex(), &second).unwrap(),
        Settled::Renamed(_)
    ));
    prepared(root, 7, 102);
    closed(NEXT);
    closed(COMMITTED);
    assert!(remove(root, &id()).unwrap());
    let left: Vec<String> = held(root).into_iter().map(|(name, _)| name).collect();
    assert_eq!(left, [FOREIGN]);
}

/// A mount at the destination of a move is refused, with no file moved.
#[test]
fn no_mount_is_crossed_at_the_destination_of_a_move() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    committed(root, 5, 100);
    std::fs::write(file(root, DAMAGED), "older").unwrap();
    let before = held(root);
    BENEATH.with(|next| *next.borrow_mut() = Some((DAMAGED.to_owned(), Errno::XDEV)));
    let refused = set_aside(root, &id(), Which::Committed).unwrap_err();
    assert!(matches!(refused, PlaceError::MountPoint(_)), "{refused}");
    assert_eq!(held(root), before);
}

/// The form is judged before any limit of this form, at both readers.
#[test]
fn a_long_file_of_a_later_form_is_foreign() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    prepared(root, 5, 100);
    let next = file(root, NEXT);
    let long = |form: u8| {
        let mut octets = std::fs::read(&next).unwrap();
        octets[9] = form;
        std::fs::write(&next, octets).unwrap();
        let written = std::fs::File::options().write(true).open(&next).unwrap();
        written.set_len(SignedFile::MAX_OCTETS + 2_000).unwrap();
    };
    long(2);
    for class in [
        read(root, &id(), &apex(), Which::Next).unwrap_err().class(),
        read_header(root, &id(), Which::Next).unwrap_err().class(),
    ] {
        assert_eq!(class, FailureClass::Foreign);
    }
    long(1);
    let unread = read(root, &id(), &apex(), Which::Next).unwrap_err();
    assert!(
        matches!(
            unread,
            SignedUnread::File {
                source: SignedFileError::TooLarge,
                ..
            }
        ),
        "{unread}"
    );
}

/// The model itself: a file whose directory was not synced is gone after a cut.
#[test]
fn a_cut_drops_what_no_sync_held() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let disk = Disk::watch(root);
    std::fs::create_dir(root.join("zones")).unwrap();
    std::fs::write(root.join("zones/file"), "octets").unwrap();
    let after = disk.borrow().cut(root);
    assert!(!after.path().join("zones").exists());
    disk.borrow_mut().synced(root);
    disk.borrow_mut().synced(&root.join("zones"));
    let after = disk.borrow().cut(root);
    assert_eq!(std::fs::read(after.path().join("zones/file")).unwrap(), b"");
    SYNCED.with(|hook| hook.borrow_mut().take());
}
