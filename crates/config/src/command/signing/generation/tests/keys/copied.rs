//! The start state of the sweeps over the ends of a signing: a disk that adopted its zones, started and
//! signed `example.test`. A process makes it once, and each case gets a copy in directories of its own.
//!
//! All copies share what a new disk draws at random: the identity of its witness, its key, the signatures
//! of its first version and the nonces of its generations. They share the time of the make too. So a test
//! that compares two disks, or that is about a first start or about one of these, makes its own disk with
//! [`Zoned::new`].

use std::collections::HashMap;
use std::fs::Permissions;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use super::*;

/// What a name of a tree stands for.
struct Entry {
    mode: u32,
    /// `None` for a directory.
    file: Option<Octets>,
}

/// A file of a tree. A generation shares each zone file that did not change with the one before, so a
/// file can have more than one name.
struct Octets {
    octets: Vec<u8>,
    /// The device and the inode, which are the same for each name of one file.
    is: (u64, u64),
    names: u64,
}

/// Each name under a directory, with the directory itself. A directory comes before its names.
type Tree = BTreeMap<PathBuf, Entry>;

struct Made {
    disk: Tree,
    keys: Tree,
    serial: u32,
}

fn read(root: &Path) -> Tree {
    let mut tree = Tree::new();
    let mut next = vec![PathBuf::new()];
    while let Some(name) = next.pop() {
        let path = root.join(&name);
        let found = path.symlink_metadata().unwrap();
        let mode = found.permissions().mode() & 0o7777;
        let file = if found.is_dir() {
            let names = std::fs::read_dir(&path).unwrap();
            next.extend(names.map(|entry| name.join(entry.unwrap().file_name())));
            None
        } else {
            assert!(found.is_file(), "{} is no file", path.display());
            Some(Octets {
                octets: std::fs::read(&path).unwrap(),
                is: (found.dev(), found.ino()),
                names: found.nlink(),
            })
        };
        tree.insert(name, Entry { mode, file });
    }
    tree
}

/// Write `tree` under `root`, an empty directory. The names of one file are the names of one file there
/// too.
fn write(tree: &Tree, root: &Path) {
    let mut written = HashMap::new();
    for (name, entry) in tree.iter().filter(|(name, _)| !name.as_os_str().is_empty()) {
        let path = root.join(name);
        let Some(file) = &entry.file else {
            std::fs::create_dir(path).unwrap();
            continue;
        };
        match written.get(&file.is) {
            Some(first) => std::fs::hard_link(first, path).unwrap(),
            None => {
                std::fs::write(&path, &file.octets).unwrap();
                written.insert(file.is, path);
            }
        }
    }
    // The names of a directory come first, because its mode can refuse them.
    for (name, entry) in tree.iter().rev() {
        std::fs::set_permissions(root.join(name), Permissions::from_mode(entry.mode)).unwrap();
    }
}

/// The disk that each copy is of. One short thread makes it, once in a process, and the test that asks
/// first waits for it. The hooks of the tests are thread-local, so no hook that this test set before
/// gets into the disk.
fn made() -> &'static Made {
    static MADE: OnceLock<Made> = OnceLock::new();
    MADE.get_or_init(|| {
        let make = || {
            let (disk, serial) = Disk::signed();
            Made {
                disk: read(disk.dir.path()),
                keys: read(disk.keys.root.path()),
                serial,
            }
        };
        std::thread::scope(|scope| scope.spawn(make).join().unwrap())
    })
}

impl Zoned {
    /// What [`Zoned::new`] gives, as a copy of one disk of this process.
    pub(super) fn copied() -> Self {
        let made = made();
        let open = settings::open_signing_for_tests();
        let dir = tempfile::tempdir().unwrap();
        write(&made.disk, dir.path());
        let keys = Files::new();
        write(&made.keys, keys.root.path());
        let disk = Disk {
            dir,
            keys,
            _open: open,
        };
        Self::of(disk, made.serial)
    }
}

/// Each value of the state file by its table, its row and its column.
fn values(disk: &Disk) -> BTreeMap<(String, usize, String), rusqlite::types::Value> {
    let file = state_root(&disk.dir).join(state::STATE_FILE);
    let connection = rusqlite::Connection::open(file).unwrap();
    let mut names = connection
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
        .unwrap();
    let names = names.query_map([], |row| row.get(0)).unwrap();
    let mut values = BTreeMap::new();
    for table in names.map(Result::<String, _>::unwrap) {
        let mut read = connection
            .prepare(&format!("SELECT * FROM \"{table}\""))
            .unwrap();
        let columns: Vec<String> = read.column_names().map(String::from).collect();
        let mut rows = read.query([]).unwrap();
        let mut at = 0;
        while let Some(row) = rows.next().unwrap() {
            for (place, column) in columns.iter().enumerate() {
                let value = row.get(place).unwrap();
                values.insert((table.clone(), at, column.clone()), value);
            }
            at += 1;
        }
    }
    values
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
    let shape = |zoned: &Zoned| {
        [zoned.disk.dir.path(), zoned.disk.keys.root.path()].map(|root| {
            let tree = read(root).into_iter();
            tree.map(|(name, entry)| (name, entry.mode, entry.file.map(|file| file.names)))
                .collect::<Vec<_>>()
        })
    };
    let (of_one, of_other) = (values(&one.disk), values(&other.disk));
    let differs = |left: &BTreeMap<_, _>, right: &BTreeMap<_, _>| {
        assert!(left.keys().eq(right.keys()));
        let pairs = left.iter().filter(|(key, value)| right[*key] != **value);
        pairs
            .map(|((table, _, column), _): (&(String, usize, String), _)| {
                format!("{table}.{column}")
            })
            .collect::<std::collections::BTreeSet<String>>()
    };
    let mut random = differs(&of_one, &of_other);
    // A time in whole seconds, so two disks have the same one or not.
    random.insert(String::from("store.made_at"));
    assert_eq!(
        random.iter().collect::<Vec<_>>(),
        [
            "commands.generation",
            "served_signed.key",
            "store.lineage",
            "store.made_at",
            "witness.digest"
        ]
    );
    let linked = |tree: &[(_, _, Option<u64>)]| tree.iter().any(|(_, _, names)| *names > Some(1));
    assert!(
        linked(&shape(&one)[0]),
        "no file of a new disk has two names"
    );
    for _ in 0..2 {
        let copy = Zoned::copied();
        assert_eq!(shape(&copy), shape(&one));
        assert!(differs(&of_one, &values(&copy.disk)).is_subset(&random));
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
