//! The copy of the serial witness in an archive, `witness-copy/serials.sqlite` (task 17d of
//! `docs/12-zone-replication/01-serial-witness.md`, ADR-317 points 1 and 2).

use super::*;
use crate::witness::{SerialWitness, WitnessRow, WitnessState, WitnessWrite};

/// A served row of `apex` in lowercased wire form at F and W `serial`.
fn served(apex: &[u8], serial: u32) -> WitnessRow {
    WitnessRow {
        apex: apex.to_vec(),
        first: serial,
        serial,
        digest: Some([7; 32]),
        digest_version: 1,
        state: WitnessState::Served,
        zone_id: None,
        served_at: 1,
        max_expire: Some(604_800),
        spent_at: None,
    }
}

/// `home.arpa.` in lowercased wire form.
const HOME: &[u8] = b"\x04home\x04arpa\x00";

/// `lab.test.` in lowercased wire form.
#[cfg(debug_assertions)]
const LAB: &[u8] = b"\x03lab\x04test\x00";

/// A state root with a generation, a ledger and the lock of the prune, and a serial witness with
/// the row of `home.arpa.` where `witness` holds, and what a backup of it carries, with the copy of
/// the witness where `copy` asks for it.
fn a_root(witness: bool, copy: bool) -> (tempfile::TempDir, What) {
    let dir = tempfile::tempdir().unwrap();
    let state_root = dir.path().join("state");
    std::fs::create_dir_all(state_root.join("generations/1")).unwrap();
    std::fs::write(
        state_root.join("generations/1/server.toml"),
        "max_retries = 4\n",
    )
    .unwrap();
    std::fs::write(state_root.join("generations/current"), "1").unwrap();
    drop(crate::ControlStore::open(&state_root).unwrap());
    crate::prune_lock::PruneLock::make(&state_root).unwrap();
    if witness {
        let (store, _) = SerialWitness::open(&state_root).unwrap();
        store
            .record(&[WitnessWrite::Serve(served(HOME, 100))])
            .unwrap();
    }
    let what = What {
        carry: Carry::Everything,
        state_root,
        telemetry: false,
        passphrase: None,
        revision: 1,
        version: String::from("0.1.0"),
        witness: copy,
    };
    (dir, what)
}

/// The rows of the copy of `staged`, opened as a restore opens it.
fn copied_rows(staged: &Staged) -> Vec<WitnessRow> {
    let directory = staged.witness_copy().unwrap().expect("a copy");
    SerialWitness::open_copy(&directory)
        .unwrap()
        .read_all()
        .unwrap()
        .rows
}

/// A backup of a state root with the witness, asked for the copy, carries it under
/// `witness-copy/serials.sqlite` with its rows, and a restore finds it there. The controls: the
/// copy not asked for, and a state root with no witness, carry no entry and give no copy. Break:
/// carry the copy where `What::witness` is false.
#[test]
fn an_archive_carries_the_copy_of_the_witness_where_asked_and_present() {
    for (witness, copy) in [(true, true), (true, false), (false, true)] {
        let (dir, what) = a_root(witness, copy);
        let archive = dir.path().join("backup.tar.gz");
        let backed = write(&what, &archive).unwrap();
        let carried = backed
            .manifest
            .entries
            .iter()
            .any(|entry| entry.path == Path::new("witness-copy/serials.sqlite"));
        assert_eq!(carried, witness && copy, "{witness} {copy}");
        let staged = stage(&archive, "0.1.0", None).unwrap();
        match witness && copy {
            true => assert_eq!(copied_rows(&staged), [served(HOME, 100)]),
            false => assert_eq!(staged.witness_copy().unwrap(), None),
        }
    }
}

/// A row that the witness takes after the copy of the generations is in the copy: the copy comes
/// after them, so it holds a row at or past each serial that a carried generation serves. Break:
/// copy the witness with the databases, before the generations, and the row is missing.
#[cfg(debug_assertions)]
#[test]
fn a_row_written_after_the_generations_is_in_the_copy() {
    let (dir, what) = a_root(true, true);
    let root = what.state_root.clone();
    AFTER_GENERATIONS.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            let (store, _) = SerialWitness::open(&root).unwrap();
            store
                .record(&[WitnessWrite::Serve(served(LAB, 5))])
                .unwrap();
        }));
    });
    let archive = dir.path().join("backup.tar.gz");
    write(&what, &archive).unwrap();
    let staged = stage(&archive, "0.1.0", None).unwrap();
    let rows = copied_rows(&staged);
    assert!(rows.contains(&served(LAB, 5)), "{rows:?}");
    assert!(rows.contains(&served(HOME, 100)), "{rows:?}");
}

/// Until the commit that opens the witness, a restore of an archive with the copy places it and
/// lists it as any other file, as a restore did before task 17d, since nothing merges it yet
/// (C-001 of r-b14): over a stray copy it is listed as replaced, and either way it lands with the
/// octets of the archive. The control: the generations are replaced as before. Break: skip the
/// entry, as the commit of the call will.
#[test]
fn a_restore_places_the_copy_as_before_the_call() {
    for stray in [false, true] {
        let (dir, what) = a_root(true, true);
        let archive = dir.path().join("backup.tar.gz");
        write(&what, &archive).unwrap();
        let target = dir.path().join("target");
        std::fs::create_dir_all(target.join("generations/1")).unwrap();
        std::fs::write(target.join("generations/1/server.toml"), "old\n").unwrap();
        let placed = target.join("witness-copy/serials.sqlite");
        if stray {
            std::fs::create_dir_all(placed.parent().unwrap()).unwrap();
            std::fs::write(&placed, b"left by an older build").unwrap();
        }
        let staged = stage(&archive, "0.1.0", None).unwrap();
        let copied = std::fs::read(
            staged
                .witness_copy()
                .unwrap()
                .unwrap()
                .join("serials.sqlite"),
        )
        .unwrap();
        let replacing = would_replace(&staged, &target);
        assert!(
            replacing.contains(&target.join("generations/1/server.toml")),
            "{replacing:?}"
        );
        assert_eq!(replacing.contains(&placed), stray, "{replacing:?}");
        let written = put_in_place(&staged, &PinnedRoot::open(&target).unwrap()).unwrap();
        assert!(written.contains(&PathBuf::from("generations/current")));
        assert!(
            written.contains(&PathBuf::from("witness-copy/serials.sqlite")),
            "{written:?}"
        );
        assert_eq!(
            std::fs::read_to_string(target.join("generations/1/server.toml")).unwrap(),
            "max_retries = 4\n"
        );
        assert_eq!(std::fs::read(&placed).unwrap(), copied);
        assert!(!target.join(crate::witness::FILE).exists());
    }
}

/// A read of whether the witness stands that fails for a cause other than a missing file fails
/// the backup, and writes no archive, so no archive leaves the copy out for a fault (R-B14-001 of
/// r-b14). The control: a witness that is not there gives an archive with no copy. Break: read any
/// error of the read as no witness.
#[cfg(debug_assertions)]
#[test]
fn a_failed_read_of_the_witness_fails_the_backup() {
    let (dir, what) = a_root(true, true);
    let archive = dir.path().join("backup.tar.gz");
    WITNESS_UNREAD.with(|unread| unread.set(true));
    let error = write(&what, &archive).unwrap_err().to_string();
    assert!(error.contains("serials.sqlite"), "{error}");
    assert!(!archive.exists());
    let (dir, what) = a_root(false, true);
    let archive = dir.path().join("backup.tar.gz");
    let backed = write(&what, &archive).unwrap();
    assert!(
        !backed
            .manifest
            .entries
            .iter()
            .any(|entry| entry.path.starts_with("witness-copy"))
    );
    assert_eq!(backed.witness_left_out, None);
}

/// A file at the name of the witness that is no store that a restore can read, such as a database
/// with no witness schema or an empty file, stays out of the archive with why, and the backup goes
/// on: a restore refuses a copy that it cannot read (C-002 of r-b14). The controls: a witness goes
/// in, and opens as a restore opens it; no file, no copy and no word. Break: put the copy in with
/// no check.
#[test]
fn a_file_that_is_no_witness_stays_out_of_the_archive() {
    for kind in ["witness", "other tables", "empty", "absent"] {
        let (dir, what) = a_root(kind == "witness", true);
        let file = what.state_root.join(crate::witness::FILE);
        match kind {
            "other tables" => rusqlite::Connection::open(&file)
                .unwrap()
                .execute_batch("CREATE TABLE notes (text TEXT)")
                .unwrap(),
            "empty" => std::fs::write(&file, b"").unwrap(),
            _ => {}
        }
        let archive = dir.path().join("backup.tar.gz");
        let backed = write(&what, &archive).unwrap();
        let carried = backed
            .manifest
            .entries
            .iter()
            .any(|entry| entry.path == Path::new("witness-copy/serials.sqlite"));
        assert_eq!(carried, kind == "witness", "{kind}");
        let staged = stage(&archive, "0.1.0", None).unwrap();
        match kind {
            "witness" => {
                assert_eq!(backed.witness_left_out, None);
                assert_eq!(copied_rows(&staged), [served(HOME, 100)]);
            }
            "absent" => assert_eq!(backed.witness_left_out, None),
            _ => {
                let why = backed.witness_left_out.expect("why the copy stays out");
                assert!(
                    why.contains("store") || why.contains("file"),
                    "{kind}: {why}"
                );
                assert_eq!(staged.witness_copy().unwrap(), None);
            }
        }
    }
}

/// The copy comes from its manifest entry alone (C-004): a name beside it in the staged directory,
/// such as a `-wal` that no checksum covers and that would replay into the copy, refuses it, and so
/// does another entry of the manifest under `witness-copy/`. The control: the copy as staged.
#[test]
fn the_copy_comes_from_its_manifest_entry_alone() {
    let (dir, what) = a_root(true, true);
    let archive = dir.path().join("backup.tar.gz");
    write(&what, &archive).unwrap();
    let staged = stage(&archive, "0.1.0", None).unwrap();
    let directory = staged.witness_copy().unwrap().expect("a copy");
    std::fs::write(directory.join("serials.sqlite-wal"), b"a log").unwrap();
    let error = staged.witness_copy().unwrap_err().to_string();
    assert!(
        error.contains("witness-copy/serials.sqlite-wal beside the copy"),
        "{error}"
    );
    std::fs::remove_file(directory.join("serials.sqlite-wal")).unwrap();
    let mut extra = stage(&archive, "0.1.0", None).unwrap();
    let mut entry = extra.manifest.entries[0].clone();
    entry.path = PathBuf::from("witness-copy/notes");
    extra.manifest.entries.push(entry);
    let error = extra.witness_copy().unwrap_err().to_string();
    assert!(error.contains("names witness-copy/notes beside"), "{error}");
    assert_eq!(copied_rows(&staged), [served(HOME, 100)]);
}
