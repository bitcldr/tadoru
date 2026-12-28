//! The copy of a state root of a test against the make that it stands for.

use std::collections::BTreeMap;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::Path;

use rusqlite::Connection;
use rusqlite::types::Value;
use sqlite_base::part::FILE;

use super::*;

/// Each table of a state file with its rows.
type Rows = BTreeMap<String, Vec<Vec<Value>>>;

/// A state root whose file the steps made, with no witness.
fn by_the_steps() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    assert!(state_file_made(root.path()).unwrap());
    witness_dropped(root.path()).unwrap();
    root
}

fn copied() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    state_file_where_none(root.path()).unwrap();
    root
}

/// The mode of `root` and of each name in it.
fn modes(root: &Path) -> BTreeMap<String, u32> {
    let names = std::fs::read_dir(root).unwrap().map(|entry| {
        let entry = entry.unwrap();
        let name = entry.file_name().into_string().unwrap();
        (name, entry.metadata().unwrap().mode())
    });
    let own = (String::from("."), root.metadata().unwrap().mode());
    names.chain([own]).collect()
}

/// The version of the header, the objects of the schema in their order, and every row of each table.
fn holds(root: &Path) -> ((i64, i64, String), Vec<Vec<Value>>, Rows) {
    let connection = Connection::open(root.join(FILE)).unwrap();
    let read = |sql: &str| -> Vec<Vec<Value>> {
        let mut statement = connection.prepare(sql).unwrap();
        let columns = statement.column_count();
        let rows = statement
            .query_map([], |row| (0..columns).map(|at| row.get(at)).collect())
            .unwrap();
        rows.map(Result::unwrap).collect()
    };
    let header = connection
        .query_row(
            "SELECT application_id, user_version, journal_mode
             FROM pragma_application_id, pragma_user_version, pragma_journal_mode",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    let schema = read("SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY rowid");
    let mut rows = Rows::new();
    for object in &schema {
        if let [Value::Text(kind), Value::Text(name), ..] = &object[..]
            && kind == "table"
        {
            rows.insert(name.clone(), read(&format!("SELECT * FROM \"{name}\"")));
        }
    }
    (header, schema, rows)
}

/// A copied root holds what the steps make in an empty one: the names, the modes, the header, the
/// schema and every row. The rows are the versions of the parts and three counters at their
/// start, so no time and no random value is there for two roots to share, and the comparison leaves
/// nothing out.
/// Breaks: the copy keeps the default mode. The witness stays in the copy. A lock file is left out.
#[test]
fn a_copied_root_is_the_one_that_the_steps_make() {
    let made = by_the_steps();
    // The first copy in a process can be the one that makes the files, so a later one counts too.
    for copy in [copied(), copied()] {
        assert_eq!(modes(copy.path()), modes(made.path()));
        let found = holds(copy.path());
        assert_eq!(found, holds(made.path()));
        let (_, schema, mut rows) = found;
        assert!(schema.len() > 30, "{} objects", schema.len());
        rows.remove("schema_parts").unwrap();
        rows.retain(|_, rows| !rows.is_empty());
        let one =
            |table: &str, id, second| (table.to_owned(), vec![vec![id, Value::Integer(second)]]);
        let first = [
            one("record_audit", Value::Integer(1), 0),
            one("record_change_era", Value::Integer(1), 1),
            one("sqlite_sequence", Value::Text("journals".into()), 0),
        ];
        assert_eq!(rows, first.into());
    }
}

/// A root whose witness is made in a copy holds what a start makes in an empty one, with the witness and
/// with no mark of a lost one: the modes, the header, the objects of the schema and every row. Two roots
/// have a lineage of their own, and the time of the make of the witness, which is that of the open. The
/// order of the objects is the one thing that differs, because the witness comes last.
/// Breaks: the witness is not made. The lineage comes from the copy. The time comes from the copy.
#[test]
fn a_root_with_its_witness_made_in_a_copy_is_the_one_that_a_start_makes() {
    let began = crate::state_file::serials::now();
    let of = |root: &Path| {
        let (header, mut schema, mut rows) = holds(root);
        schema.sort_by_key(|object| format!("{object:?}"));
        for table in rows.values_mut() {
            table.sort_by_key(|row| format!("{row:?}"));
        }
        // The lineage and the time leave the comparison, and every other column stays in it.
        let store = rows.get_mut("store").expect("the witness is made");
        let [store] = &mut store[..] else {
            panic!("one store row, not {store:?}");
        };
        let [_, made_at @ Value::Integer(_), lineage @ Value::Blob(_), ..] = &mut store[..] else {
            panic!("another store row: {store:?}");
        };
        let at = std::mem::replace(made_at, Value::Null);
        assert!(matches!(at, Value::Integer(at) if at >= began), "{at:?}");
        let lineage = std::mem::replace(lineage, Value::Null);
        ((modes(root), header, schema, rows), lineage)
    };
    let new = || tempfile::tempdir().unwrap();
    let mut lineages = Vec::new();
    let ledger = |root: &Path| drop(control(root).unwrap());
    let serials = |root: &Path| drop(witness(root).unwrap());
    let accounts = |root: &Path| drop(command_store(root).unwrap());
    let opens: [&dyn Fn(&Path); 3] = [&ledger, &serials, &accounts];
    for open in opens {
        // The same open runs over the file of a start, because it sets the mode of the journal.
        let made = new();
        state_file(made.path()).unwrap();
        open(made.path());
        let root = new();
        open(root.path());
        let (made, first) = of(made.path());
        let (copied, second) = of(root.path());
        assert_eq!(copied, made);
        for lineage in [first, second] {
            assert!(
                !lineages.contains(&lineage),
                "a lineage that two roots have"
            );
            lineages.push(lineage);
        }
    }
}

/// Two copied roots share no file, and a start over each gives its witness an identity of its own.
/// Break: the files are kept with the witness in them.
#[test]
fn two_copied_roots_share_nothing() {
    let (one, other) = (copied(), copied());
    for name in modes(one.path()).into_keys().filter(|name| name != ".") {
        let identity = |root: &Path| root.join(&name).metadata().unwrap().ino();
        assert_ne!(identity(one.path()), identity(other.path()), "{name}");
    }
    let lineage = |root: &Path| -> Vec<u8> {
        drop(witness(root).unwrap());
        Connection::open(root.join(FILE))
            .unwrap()
            .query_row("SELECT lineage FROM store", [], |row| row.get(0))
            .unwrap()
    };
    assert_ne!(lineage(one.path()), lineage(other.path()));
}

/// A root that a start left something in gets its state file from the make: beside the side file of a
/// lost state file, or the pointer of a generation, the ledger holds the mark of a lost witness, which
/// no copy has. A folder is no file, and a state file that stands is left as it is.
/// Breaks: a root with any file takes the copy. The pointer of a generation is not looked for. A root
/// with a folder takes the make.
#[test]
fn only_a_root_with_no_file_is_copied_into() {
    let marked = |root: &Path| -> bool {
        let connection = Connection::open(root.join(FILE)).unwrap();
        let sql = "SELECT EXISTS (SELECT 1 FROM witness_since)";
        connection.query_row(sql, [], |row| row.get(0)).unwrap()
    };
    assert!(!marked(copied().path()));

    for left in [format!("{FILE}-wal"), String::from("generations/current")] {
        let lost = tempfile::tempdir().unwrap();
        std::fs::create_dir(lost.path().join("generations")).unwrap();
        std::fs::write(lost.path().join(&left), b"").unwrap();
        state_file_where_none(lost.path()).unwrap();
        assert!(marked(lost.path()), "{left}");
    }

    let stands = copied();
    let file = stands.path().join(FILE);
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o400)).unwrap();
    let before = (
        file.metadata().unwrap().ino(),
        std::fs::read(&file).unwrap(),
    );
    state_file_where_none(stands.path()).unwrap();
    assert_eq!(file.metadata().unwrap().ino(), before.0);
    assert_eq!(std::fs::read(&file).unwrap(), before.1);

    let foldered = tempfile::tempdir().unwrap();
    std::fs::create_dir(foldered.path().join("generations")).unwrap();
    assert!(hooks::holds_no_file(foldered.path()).unwrap());
    std::fs::write(foldered.path().join("a file"), b"").unwrap();
    assert!(!hooks::holds_no_file(foldered.path()).unwrap());
}
