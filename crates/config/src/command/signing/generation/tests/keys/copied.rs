//! The start state of the sweeps over the ends of a signing: a disk that adopted its zones, started and
//! signed `example.test`. A process makes it once, and each case gets a copy in directories of its own.
//!
//! All copies share what a new disk draws at random. So a test that compares two disks, or that is about
//! a first start or about one of these, makes its own disk with [`Zoned::new`].

use std::sync::OnceLock;

use super::*;
use crate::command::tests::disk_copy::{Tree, are_new_disks, made_once};

struct Made {
    disk: Tree,
    keys: Tree,
    serial: u32,
}

/// The disk that each copy is of.
fn made() -> &'static Made {
    static MADE: OnceLock<Made> = OnceLock::new();
    made_once(&MADE, || {
        let (disk, serial) = Disk::signed();
        Made {
            disk: Tree::read(disk.dir.path()),
            keys: Tree::read(disk.keys.root.path()),
            serial,
        }
    })
}

impl Zoned {
    /// What [`Zoned::new`] gives, as a copy of one disk of this process.
    pub(super) fn copied() -> Self {
        let made = made();
        let open = settings::open_signing_for_tests();
        let dir = made.disk.copied();
        let keys = Files::new();
        made.keys.write(keys.root.path());
        let disk = Disk {
            dir,
            keys,
            _open: open,
        };
        Self::of(disk, made.serial)
    }
}

/// A copy against two new disks: the same names with the same modes, as many names for each file, and
/// the same tables and rows. A value that two new disks share is the one of the copy, and only the
/// values that are listed here differ between two new disks. A copy starts as a new disk does, serves
/// the same serial with a signature, and a change of a copy, or of its key files, does not reach the
/// next one.
/// Breaks: a file is left out. A mode is not set. The key files are not copied. Each name gets a file of
/// its own. All copies have one directory of key files.
#[test]
fn a_copy_is_a_disk_that_signed_its_zone() {
    let (one, other) = (Zoned::new(), Zoned::new());
    let keys = Tree::read(one.disk.keys.root.path());
    for _ in 0..2 {
        let copy = Zoned::copied();
        are_new_disks(
            [&one, &other].map(|zoned| zoned.disk.dir.path()),
            &[copy.disk.dir.path()],
            &[
                "commands.generation",
                "served_signed.key",
                "store.lineage",
                "store.made_at",
                "witness.digest",
            ],
        );
        let copied = Tree::read(copy.disk.keys.root.path());
        assert_eq!(copied.shape(), keys.shape());
        assert_eq!(copy.serial, one.serial);
        assert_eq!(copy.served_key(), Some(copy.from));
        copy.is_clean("a copy");

        let server = copy.start();
        assert_eq!(server.serves(), Ok(copy.serial));
        assert!(held(&server).is_empty());
        server.edit("edit", copy.serial + 1, 9).unwrap();
        assert!(server.serves().unwrap() > copy.serial);
        copy.disk.keys.put(&id(), &key(APEX).0);
    }
}
