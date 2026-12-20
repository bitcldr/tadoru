//! An archive that holds a side file of a database is refused, in its manifest and among the
//! entries that `tar` unpacks, and the unpacked entries meet the reserved names of a node too.

use super::tests::{
    a_server, a_server_with_a_database, keys_in, placed, planted_at_the_put, rewrite_with,
    with_listed, with_unlisted,
};
use super::*;

/// The write-ahead log of a real store whose committed frames hold a row that its main file lacks:
/// the bytes of the log, checked by an open of the main file with the log and without it.
fn frames_with_a_row_the_main_file_lacks() -> Vec<u8> {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("planted.sqlite");
    let connection = rusqlite::Connection::open(&store).unwrap();
    connection
        .execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA wal_autocheckpoint = 0;
             CREATE TABLE t (x TEXT);
             INSERT INTO t VALUES ('in the main file');
             PRAGMA wal_checkpoint(TRUNCATE);
             INSERT INTO t VALUES ('only in the log');",
        )
        .unwrap();
    let main = std::fs::read(&store).unwrap();
    let log = std::fs::read(dir.path().join("planted.sqlite-wal")).unwrap();
    let rows = |with_log: bool| {
        let copy = tempfile::tempdir().unwrap();
        std::fs::write(copy.path().join("copy.sqlite"), &main).unwrap();
        if with_log {
            std::fs::write(copy.path().join("copy.sqlite-wal"), &log).unwrap();
        }
        let opened = rusqlite::Connection::open(copy.path().join("copy.sqlite")).unwrap();
        opened
            .query_row("SELECT count(*) FROM t", [], |row| row.get::<_, i64>(0))
            .unwrap()
    };
    assert_eq!(
        (rows(false), rows(true)),
        (1, 2),
        "the log holds a row of its own"
    );
    drop(connection);
    log
}

/// A regular file at `name` inside the archive, with `bytes`.
fn a_file(name: &str, bytes: &[u8]) -> impl FnOnce(&mut tar::Builder<Vec<u8>>) + use<> {
    let name = name.to_string();
    let bytes = bytes.to_vec();
    move |writing: &mut tar::Builder<Vec<u8>>| {
        let mut header = tar::Header::new_gnu();
        header.set_size(bytes.len() as u64);
        header.set_mode(0o600);
        header.set_cksum();
        writing.append_data(&mut header, name, &bytes[..]).unwrap();
    }
}

fn refusal(error: &StoreError) -> String {
    error.to_string()
}

/// A side file named in the manifest alone, with no entry for it in the archive, is refused by the
/// check of the paths, at the front of the manifest and at its end, in any case and at any depth.
/// Break: drop the check of side files in `check_path`, and these stage, since no entry is
/// unpacked for the walk to find.
#[test]
fn a_side_file_named_in_the_manifest_is_refused() {
    let (dir, what) = a_server();
    let archive = dir.path().join("backup.tar.gz");
    let backed = write(&what, &archive).unwrap();
    for name in [
        "other.sqlite-wal",
        "telemetry.sqlite-wal",
        "other.sqlite-shm",
        "other.sqlite-journal",
        "CONTROL.SQLITE-WAL",
        "witness-copy/other.sqlite-wal",
        "secrets/dnssec/zones.sqlite-journal",
    ] {
        for front in [true, false] {
            let mut manifest = backed.manifest.clone();
            let mut planted = manifest.entries[0].clone();
            planted.path = PathBuf::from(name);
            match front {
                true => manifest.entries.insert(0, planted),
                false => manifest.entries.push(planted),
            }
            let crafted = dir.path().join("crafted.tar.gz");
            rewrite_with(&archive, &crafted, &manifest);
            let error = stage(&crafted, "0.1.0", what.passphrase.as_ref()).expect_err(name);
            assert_eq!(
                refusal(&error),
                format!(
                    "checking the archive: {name} is a side file of a database, which no backup \
                     writes, so this archive is not one to unpack"
                ),
                "{name}, at the front: {front}"
            );
        }
    }
}

/// A side file that the manifest does not list, which `tar` unpacks all the same, is refused
/// before any staged database opens: committed frames of a real store at the name of the log of
/// the ledger file of an older build, the others in another case, deeper, as a link and as a directory. The same
/// frames listed in the manifest with their own checksum are refused too. Break: drop the check of
/// side files in the walk, and the unlisted ones stage.
#[test]
fn an_unpacked_side_file_is_refused() {
    let (dir, what) = a_server();
    let archive = dir.path().join("backup.tar.gz");
    let backed = write(&what, &archive).unwrap();
    let frames = frames_with_a_row_the_main_file_lacks();
    let link = |writing: &mut tar::Builder<Vec<u8>>| {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Symlink);
        header.set_size(0);
        header.set_mode(0o600);
        writing
            .append_link(&mut header, "state/telemetry.sqlite-wal", "/tmp/elsewhere")
            .unwrap();
    };
    let directory = |writing: &mut tar::Builder<Vec<u8>>| {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Directory);
        header.set_size(0);
        header.set_mode(0o700);
        header.set_cksum();
        writing
            .append_data(
                &mut header,
                "state/secrets/zones.sqlite-wal/",
                std::io::empty(),
            )
            .unwrap();
    };
    type Extra = Box<dyn FnOnce(&mut tar::Builder<Vec<u8>>)>;
    let cases: [(&str, &str, Extra); 5] = [
        (
            "the frames",
            "other.sqlite-wal",
            Box::new(a_file("state/other.sqlite-wal", &frames)),
        ),
        (
            "another case",
            "CONTROL.SQLITE-SHM",
            Box::new(a_file("state/CONTROL.SQLITE-SHM", b"shared")),
        ),
        (
            "deeper",
            "witness-copy/other.sqlite-journal",
            Box::new(a_file("state/witness-copy/other.sqlite-journal", b"pages")),
        ),
        // A link is refused as a link, before it is unpacked.
        ("a link", "telemetry.sqlite-wal", Box::new(link)),
        (
            "a directory",
            "secrets/zones.sqlite-wal",
            Box::new(directory),
        ),
    ];
    let crafted = dir.path().join("crafted.tar.gz");
    for (case, name, extra) in cases {
        with_unlisted(&archive, &crafted, extra);
        let error = stage(&crafted, "0.1.0", what.passphrase.as_ref()).expect_err(case);
        let what = match case {
            "a link" => "a link",
            _ => "a side file of a database",
        };
        assert_eq!(
            refusal(&error),
            format!(
                "checking the archive: {name} is {what}, which no backup writes, so this archive \
                 is not one to unpack"
            ),
            "{case}"
        );
    }

    // The frames listed, with their own size and checksum, after the database.
    let mut manifest = backed.manifest.clone();
    manifest.entries.push(Entry {
        path: PathBuf::from("other.sqlite-wal"),
        bytes: frames.len() as u64,
        blake3: blake3::hash(&frames).to_hex().to_string(),
        encrypted: false,
    });
    let listed = dir.path().join("listed.tar.gz");
    rewrite_with(&archive, &listed, &manifest);
    with_unlisted(&listed, &crafted, a_file("state/other.sqlite-wal", &frames));
    let error = stage(&crafted, "0.1.0", what.passphrase.as_ref()).expect_err("listed frames");
    assert!(
        refusal(&error).contains("other.sqlite-wal is a side file of a database"),
        "{error}"
    );
}

/// A name that only looks like a side file stages: a list file named `x-wal.txt` below
/// `generations/`, unpacked and listed, and as a path of the manifest. The control of the two
/// tests above.
#[test]
fn a_name_that_only_looks_like_a_side_file_is_taken() {
    let (dir, what) = a_server();
    let archive = dir.path().join("backup.tar.gz");
    write(&what, &archive).unwrap();
    let crafted = dir.path().join("crafted.tar.gz");
    with_listed(
        &archive,
        &crafted,
        "generations/1/blocklists/x-wal.txt",
        b"example.com\n",
    );
    stage(&crafted, "0.1.0", what.passphrase.as_ref()).unwrap();
    check_path(Path::new("generations/1/blocklists/x-wal.txt")).unwrap();
    check_path(Path::new("generations/1/blocklists/x.sqlite-wal.txt")).unwrap();
}

/// Each reserved name of a node that the manifest does not list, which `tar` unpacks at the root of
/// the state root, is refused with the words of its refusal in the manifest, in another case too.
/// The control: the same name below `generations/`. Break: check only the state file in the walk,
/// and every other name stages.
#[test]
fn an_unpacked_reserved_name_is_refused() {
    let (dir, what) = a_server();
    let archive = dir.path().join("backup.tar.gz");
    write(&what, &archive).unwrap();
    let crafted = dir.path().join("crafted.tar.gz");
    for (name, words) in [
        ("owner.sqlite", "is a lock of the node"),
        ("OWNER.LOCK", "is a lock of the node"),
        ("AUTH.LOCK", "is a lock of the node"),
        (
            format!("{}.new", crate::older_build::SERIALS).as_str(),
            "is the serial witness of the node",
        ),
        (
            "aging.clock.new",
            "is the file of the zone clock of the node",
        ),
        ("State.Sqlite", "is a name of the state file of a node"),
        ("projected.toml", "is a copy of an overwritten edit"),
        (
            "overwritten/server.toml",
            "is a copy of an overwritten edit",
        ),
        ("pending-lists.toml.new", "is the record of the lists"),
    ] {
        with_unlisted(&archive, &crafted, a_file(&format!("state/{name}"), b"x"));
        let error = stage(&crafted, "0.1.0", what.passphrase.as_ref()).expect_err(name);
        let first = name.split('/').next().unwrap();
        assert!(
            refusal(&error).starts_with(&format!("checking the archive: {first} {words}")),
            "{name}: {error}"
        );
        with_listed(&archive, &crafted, &format!("generations/1/{name}"), b"x");
        stage(&crafted, "0.1.0", what.passphrase.as_ref()).unwrap();
    }
}

/// A rollback journal of the database that was here goes with the restore, as its log and its
/// shared memory do, and the restored store opens. The journal comes after the sweep, right before
/// the put of the database, so the put alone meets it. Break: remove `-journal` from the side files
/// that `put_file` removes, and the journal stays.
#[test]
fn a_restored_database_leaves_no_old_rollback_journal() {
    let (dir, what, database) = a_server_with_a_database();
    let archive = dir.path().join("backup.tar.gz");
    write(&what, &archive).unwrap();
    let journal = database.with_file_name("keys.sqlite-journal");
    let at = journal.clone();
    let _hooked = planted_at_the_put(&what.state_root, move |_| {
        std::fs::write(&at, "old pages").unwrap();
    });
    let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
    placed(&staged, &what.state_root).unwrap();
    assert!(
        std::fs::symlink_metadata(&journal)
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
    );
    assert_eq!(keys_in(&database), 1);
}

/// The archive `from` again at `to`: each entry for which `keep` holds, then what `extra` appends.
/// Gives the bytes of each regular entry that it left out, by its name in the archive.
fn rebuilt(
    from: &Path,
    to: &Path,
    keep: impl Fn(&Path) -> bool,
    extra: impl FnOnce(&mut tar::Builder<Vec<u8>>),
) -> Vec<(PathBuf, Vec<u8>)> {
    use std::io::Read as _;
    let mut writing = tar::Builder::new(Vec::new());
    let mut left_out = Vec::new();
    let file = std::fs::File::open(from).unwrap();
    let mut reading = tar::Archive::new(flate2::read::GzDecoder::new(file));
    for entry in reading.entries().unwrap() {
        let mut entry = entry.unwrap();
        let path = entry.path().unwrap().into_owned();
        let header = entry.header().clone();
        if keep(&path) {
            writing.append(&header, entry).unwrap();
        } else if header.entry_type().is_file() {
            let mut bytes = Vec::new();
            entry.read_to_end(&mut bytes).unwrap();
            left_out.push((path, bytes));
        }
    }
    extra(&mut writing);
    let bytes = writing.into_inner().unwrap();
    let mut gzip = flate2::write::GzEncoder::new(
        std::fs::File::create(to).unwrap(),
        flate2::Compression::default(),
    );
    std::io::Write::write_all(&mut gzip, &bytes).unwrap();
    gzip.finish().unwrap();
    left_out
}

/// A symbolic link at `name` inside the archive, to `target`.
fn a_link(name: &str, target: &Path) -> impl FnOnce(&mut tar::Builder<Vec<u8>>) + use<> {
    let name = name.to_string();
    let target = target.to_path_buf();
    move |writing: &mut tar::Builder<Vec<u8>>| {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Symlink);
        header.set_size(0);
        header.set_mode(0o777);
        writing.append_link(&mut header, name, target).unwrap();
    }
}

/// Beside `state` and `manifest.json`, an archive holds nothing: an unlisted side file under the
/// names of the scratch stores of the witness, which the restore makes beside `state`, and any
/// other name, are refused. The control: the archive as the backup wrote it
/// stages. Break: walk `state` alone, as before, and these stage.
#[test]
fn a_name_beside_the_state_root_is_refused() {
    let (dir, what) = a_server();
    let archive = dir.path().join("backup.tar.gz");
    write(&what, &archive).unwrap();
    stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
    let crafted = dir.path().join("crafted.tar.gz");
    for (name, top) in [
        (
            "witness-preflight/other.sqlite-journal",
            "witness-preflight",
        ),
        ("witness-dry-run/here/other.sqlite-wal", "witness-dry-run"),
        ("notes.txt", "notes.txt"),
    ] {
        with_unlisted(&archive, &crafted, a_file(name, b"pages"));
        let error = stage(&crafted, "0.1.0", what.passphrase.as_ref()).expect_err(name);
        assert_eq!(
            refusal(&error),
            format!(
                "checking the names of the archive: {top} is beside the state root in the archive, where a \
                 backup writes nothing but its manifest, so this archive is not one to unpack"
            ),
            "{name}"
        );
    }
}

/// An archive whose `state` is a link to a directory outside it, with the files that its manifest
/// lists there, is refused for the link, with no word of its target, and the database there is
/// left byte for byte. Break: follow the link, and it stages.
#[test]
fn a_linked_state_root_is_refused() {
    let (dir, what) = a_server();
    let archive = dir.path().join("backup.tar.gz");
    write(&what, &archive).unwrap();
    let outside = dir.path().join("outside");
    let crafted = dir.path().join("crafted.tar.gz");
    let left_out = rebuilt(
        &archive,
        &crafted,
        |path| path == Path::new(MANIFEST) || path == Path::new(MANIFEST_MAC),
        a_link("state", &outside),
    );
    for (path, bytes) in &left_out {
        let at = outside.join(path.strip_prefix("state").unwrap());
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        std::fs::write(at, bytes).unwrap();
    }
    let ledger = outside.join(ledger_entry());
    let before = std::fs::read(&ledger).unwrap();
    let error = stage(&crafted, "0.1.0", what.passphrase.as_ref()).expect_err("a linked root");
    assert_eq!(
        refusal(&error),
        "checking the archive: state is a link, which no backup writes, so this archive is not one \
         to unpack"
    );
    assert_eq!(std::fs::read(&ledger).unwrap(), before);
}

/// A link on the way to a listed file, `state/secrets` to a directory outside the archive that
/// holds the listed key, is refused, with the path inside the archive. Break: drop the refusal of
/// a link, and it stages.
#[test]
fn a_link_on_the_way_to_a_listed_file_is_refused() {
    let (dir, what) = a_server();
    let archive = dir.path().join("backup.tar.gz");
    write(&what, &archive).unwrap();
    let outside = dir.path().join("outside");
    let crafted = dir.path().join("crafted.tar.gz");
    let left_out = rebuilt(
        &archive,
        &crafted,
        |path| !path.starts_with("state/secrets"),
        a_link("state/secrets", &outside),
    );
    assert!(!left_out.is_empty());
    for (path, bytes) in &left_out {
        let at = outside.join(path.strip_prefix("state/secrets").unwrap());
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        std::fs::write(at, bytes).unwrap();
    }
    let error = stage(&crafted, "0.1.0", what.passphrase.as_ref()).expect_err("a link on the way");
    assert_eq!(
        refusal(&error),
        "checking the archive: secrets is a link, which no backup writes, so this archive is not \
         one to unpack"
    );
}

/// A name outside ASCII where a database opens is refused, unlisted at the root and below it, and
/// as a path of the manifest: a volume that folds Unicode takes `control.ſqlite-wal` (long s) as
/// the log of the ledger. The control: a listed file of the config root outside
/// ASCII below `generations/` stages. Break: check ASCII at the first part of the manifest alone, as
/// before.
#[test]
fn a_name_outside_ascii_where_a_database_opens_is_refused() {
    let (dir, what) = a_server();
    let archive = dir.path().join("backup.tar.gz");
    write(&what, &archive).unwrap();
    let crafted = dir.path().join("crafted.tar.gz");
    for name in [
        "control.\u{17f}qlite-wal",
        "witness-copy/serials.\u{17f}qlite-wal",
    ] {
        with_unlisted(
            &archive,
            &crafted,
            a_file(&format!("state/{name}"), b"frames"),
        );
        let error = stage(&crafted, "0.1.0", what.passphrase.as_ref()).expect_err(name);
        assert!(
            refusal(&error).contains(&format!("{name} holds a part outside ASCII")),
            "{name}: {error}"
        );
    }
    let error = check_path(Path::new("secrets/dnssec/k\u{e9}y")).expect_err("a deeper part");
    assert!(
        refusal(&error).contains("holds a part outside ASCII"),
        "{error}"
    );
    with_listed(
        &archive,
        &crafted,
        "generations/1/caf\u{e9}.toml",
        b"# a note\n",
    );
    stage(&crafted, "0.1.0", what.passphrase.as_ref()).unwrap();
    check_path(Path::new("generations/1/caf\u{e9}.toml")).unwrap();
}

/// A file of the config root under a name that looks like a side file of a database, or like a
/// database, is backed up, staged and put back whole, with the mode of a file of the config root,
/// and no file beside it goes: no database opens under `generations/`. Break: apply the rule of
/// side files under `generations/` too, and the archive that the backup wrote is refused.
#[test]
fn a_file_of_the_config_root_under_such_a_name_comes_back_whole() {
    use std::os::unix::fs::PermissionsExt as _;
    let (dir, what) = a_server();
    let generation = what.state_root.join("generations/1");
    std::fs::create_dir_all(generation.join("lists")).unwrap();
    let files = [
        ("notes.sqlite-journal", &b"a note"[..]),
        ("lists/a.sqlite-wal", &b"example.com\n"[..]),
        ("lists/b.sqlite", &b"example.net\n"[..]),
        ("lists/b.sqlite-shm", &b"example.org\n"[..]),
    ];
    for (name, bytes) in files {
        std::fs::write(generation.join(name), bytes).unwrap();
    }
    let archive = dir.path().join("backup.tar.gz");
    write(&what, &archive).unwrap();
    let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
    let target = dir.path().join("target");
    placed(&staged, &target).unwrap();
    for (name, bytes) in files {
        let path = target.join("generations/1").join(name);
        assert_eq!(std::fs::read(&path).unwrap(), bytes, "{name}");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, RESTORED_FILE_MODE, "{name}");
    }
}

/// A directory at the name of a side file of a database that the restore puts in place is a
/// blocker before the mark, by its own path. One that comes after the sweep of `secrets/`, right
/// before the put, stops the put, and the error names the side file, not the database. Break: show
/// the path of the database in the error.
#[test]
fn a_side_file_that_is_no_file_blocks_the_restore_and_is_named() {
    let (dir, what, database) = a_server_with_a_database();
    let archive = dir.path().join("backup.tar.gz");
    write(&what, &archive).unwrap();
    let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
    let pinned = PinnedRoot::open(&what.state_root).unwrap();
    assert_eq!(
        database_side_blockers(&staged, &pinned).unwrap(),
        Vec::<PathBuf>::new()
    );
    let journal = database.with_file_name("keys.sqlite-journal");
    std::fs::create_dir(&journal).unwrap();
    assert_eq!(
        database_side_blockers(&staged, &pinned).unwrap(),
        vec![journal.clone()]
    );
    let at = journal.clone();
    let _hooked = planted_at_the_put(&what.state_root, move |_| {
        let _ = std::fs::create_dir(&at);
    });
    let error = put_in_place(&staged, &pinned).expect_err("a directory at the journal");
    assert!(
        refusal(&error).contains(&journal.display().to_string()),
        "{error}"
    );
}

/// A link whose spelling differs from the path of the manifest, `state/secrets/DNSSEC` beside the
/// listed `secrets/dnssec/key`, and a link that the manifest never names, are each refused: on a
/// volume that ignores case the first stands for the listed directory, and the restore would write
/// the opened secret through it. The bytes outside stay as they are. Break: refuse
/// a link only where its exact path is an ancestor of a listed file, as before, and both stage.
#[test]
fn every_link_in_the_archive_is_refused() {
    let (dir, what) = a_server();
    let archive = dir.path().join("backup.tar.gz");
    write(&what, &archive).unwrap();
    let outside = dir.path().join("outside");
    std::fs::create_dir(&outside).unwrap();
    std::fs::write(outside.join("key"), b"bytes of another file").unwrap();
    let crafted = dir.path().join("crafted.tar.gz");
    for (name, shown) in [
        ("state/secrets/DNSSEC", "secrets/DNSSEC"),
        ("state/generations/elsewhere", "generations/elsewhere"),
    ] {
        with_unlisted(&archive, &crafted, a_link(name, &outside));
        let error = stage(&crafted, "0.1.0", what.passphrase.as_ref()).expect_err(name);
        assert_eq!(
            refusal(&error),
            format!(
                "checking the archive: {shown} is a link, which no backup writes, so this archive \
                 is not one to unpack"
            )
        );
        assert_eq!(
            std::fs::read(outside.join("key")).unwrap(),
            b"bytes of another file"
        );
    }
}

/// The staging directory is the owner's alone from its make, whatever the umask, and an archive
/// whose directories carry mode 0777 does not open it to another user. Break: make
/// it with `tempfile::tempdir`, which takes the umask, and the mode is 0755 under 022.
#[test]
fn the_staging_directory_is_the_owners_alone() {
    use std::os::unix::fs::PermissionsExt as _;
    let (dir, what) = a_server();
    let archive = dir.path().join("backup.tar.gz");
    write(&what, &archive).unwrap();
    let open = dir.path().join("open.tar.gz");
    rebuilt(
        &archive,
        &open,
        |_| true,
        |writing: &mut tar::Builder<Vec<u8>>| {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Directory);
            header.set_size(0);
            header.set_mode(0o777);
            header.set_cksum();
            writing
                .append_data(&mut header, "state/generations/", std::io::empty())
                .unwrap();
        },
    );
    let staged = stage(&open, "0.1.0", what.passphrase.as_ref()).unwrap();
    let mode = std::fs::metadata(staged.directory.path())
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o700);
}
