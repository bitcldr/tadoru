//! A disk that a process makes once, and that each case of a test gets as a copy in a directory of its
//! own.
//!
//! All copies share what a new disk draws at random: the identity of its witness and of its journals, its
//! keys, its signatures and the nonces of its generations. So a test that compares two disks, or that is
//! about a first start or about one of these, makes a disk of its own.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::Permissions;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// What `make` gives, once in a process. One short thread makes it, and the test that asks first waits
/// for it. The hooks of the tests are thread-local, so no hook that this test set before gets into it.
pub(in crate::command) fn made_once<T: Send + Sync>(
    made: &'static OnceLock<T>,
    make: impl FnOnce() -> T + Send,
) -> &'static T {
    made.get_or_init(|| std::thread::scope(|scope| scope.spawn(make).join().unwrap()))
}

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
pub(in crate::command) struct Tree(BTreeMap<PathBuf, Entry>);

impl Tree {
    pub(in crate::command) fn read(root: &Path) -> Self {
        let mut tree = BTreeMap::new();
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
        Self(tree)
    }

    /// Write the tree under `root`, an empty directory. The names of one file are the names of one file
    /// there too. A read of the new tree has to give the same names, modes and octets.
    pub(in crate::command) fn write(&self, root: &Path) {
        let mut written = HashMap::new();
        for (name, entry) in self
            .0
            .iter()
            .filter(|(name, _)| !name.as_os_str().is_empty())
        {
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
        for (name, entry) in self.0.iter().rev() {
            std::fs::set_permissions(root.join(name), Permissions::from_mode(entry.mode)).unwrap();
        }
        let read = Self::read(root);
        assert_eq!(read.shape(), self.shape());
        for (name, entry) in &self.0 {
            let copy = read.0[name].file.as_ref().map(|file| &file.octets);
            let is_same = copy == entry.file.as_ref().map(|file| &file.octets);
            assert!(is_same, "{} has other octets", name.display());
        }
    }

    /// The tree in a new directory.
    pub(in crate::command) fn copied(&self) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        self.write(dir.path());
        dir
    }

    /// Each name with its mode, and for a file how many names it has.
    pub(in crate::command) fn shape(&self) -> Vec<(&Path, u32, Option<u64>)> {
        let names = self.0.iter();
        names
            .map(|(name, entry)| {
                let links = entry.file.as_ref().map(|file| file.names);
                (name.as_path(), entry.mode, links)
            })
            .collect()
    }
}

/// The values of a state file by their table, their row and their column.
type Values = BTreeMap<(String, usize, String), rusqlite::types::Value>;

/// The values of the state file of the disk at `root`.
fn values(root: &Path) -> Values {
    let file = root.join("state").join(state::STATE_FILE);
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

/// The columns whose values are not the same in `left` and `right`.
fn differs(left: &Values, right: &Values) -> BTreeSet<String> {
    assert!(left.keys().eq(right.keys()));
    let pairs = left.iter().filter(|(key, value)| right[*key] != **value);
    pairs
        .map(|((table, _, column), _)| format!("{table}.{column}"))
        .collect()
}

/// The columns that hold a time in whole seconds, so two disks have the same one or not.
const TIMES: [&str; 4] = [
    "served_signed.brought_at",
    "served_signed.since",
    "store.made_at",
    "witness.served_at",
];

/// `copies` against two new disks, `one` and `other`: the same names with the same modes, as many
/// names for each file, and the same tables and rows. A value that two new disks share is the one of
/// a copy, and only the columns of `random` differ between two new disks. It names the times that a disk of
/// this kind holds too.
pub(in crate::command) fn are_new_disks(
    [one, other]: [&Path; 2],
    copies: &[&Path],
    random: &[&str],
) {
    let new = Tree::read(one);
    let of_one = values(one);
    let mut differ = differs(&of_one, &values(other));
    let times = TIMES.iter().filter(|time| random.contains(time));
    differ.extend(times.map(|time| String::from(*time)));
    assert_eq!(differ.iter().collect::<Vec<_>>(), random);
    let is_linked = new.shape().iter().any(|(_, _, names)| *names > Some(1));
    assert!(is_linked, "no file of a new disk has two names");
    for copy in copies {
        assert_eq!(Tree::read(copy).shape(), new.shape());
        assert!(differs(&of_one, &values(copy)).is_subset(&differ));
    }
}
