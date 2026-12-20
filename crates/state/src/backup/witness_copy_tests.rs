//! The copy of the serial witness in an archive, the part `serials` alone in `parts/serials.sqlite`.

use super::*;
use crate::witness::{SerialWitness, WitnessRow, WitnessState, WitnessWrite};
use dns_proto::Serial;

/// A served row of `apex` in lowercased wire form at F and W `serial`.
fn served(apex: &[u8], serial: u32) -> WitnessRow {
    WitnessRow {
        apex: apex.to_vec(),
        first: Serial::new(serial),
        serial: Serial::new(serial),
        digest: Some([7; 32]),
        digest_version: 1,
        state: WitnessState::Served,
        zone_id: None,
        served_at: UnixSeconds::new(1),
        max_expire: Some(604_800),
        spent_at: None,
    }
}

/// `home.arpa.` in lowercased wire form.
const HOME: &[u8] = b"\x04home\x04arpa\x00";

/// `lab.test.` in lowercased wire form.
#[cfg(debug_assertions)]
const LAB: &[u8] = b"\x03lab\x04test\x00";

/// A state root with a generation and the lock of the prune, and where `witness` holds a state
/// file, whose serial witness holds the row of `home.arpa.`, and what a backup of it carries, with
/// the copy of the witness where `copy` asks for it. A state file holds every part, so a root with
/// no witness is a root with no state file.
fn a_root(witness: bool, copy: bool) -> (tempfile::TempDir, What) {
    let dir = tempfile::tempdir().unwrap();
    let state_root = dir.path().join("state");
    // The first start makes the state file before the first generation.
    if witness {
        drop(crate::state_file::testing::control(&state_root).unwrap());
    }
    std::fs::create_dir_all(state_root.join("generations/1")).unwrap();
    std::fs::write(
        state_root.join("generations/1/server.toml"),
        "max_retries = 4\n",
    )
    .unwrap();
    std::fs::write(state_root.join("generations/current"), "1").unwrap();
    crate::prune_lock::PruneLock::make(&state_root).unwrap();
    if witness {
        let store = crate::state_file::testing::witness(&state_root).unwrap();
        store
            .record(&[WitnessWrite::Serve(served(HOME, 100))])
            .unwrap();
    }
    let what = What {
        carry: Carry::Everything,
        state_root,
        telemetry: false,
        passphrase: None,
        revision: Revision::new(1),
        version: String::from("0.1.0"),
        witness: copy,
    };
    (dir, what)
}

/// The rows of the copy of `staged`, opened as a restore opens it.
fn copied_rows(staged: &Staged) -> Vec<WitnessRow> {
    let file = staged.witness_copy().unwrap().expect("a copy");
    let opened = staged.directory.path().join("opened");
    std::fs::create_dir_all(&opened).unwrap();
    let rows = SerialWitness::open_copy(&file, &opened)
        .unwrap()
        .read_all()
        .unwrap()
        .rows;
    std::fs::remove_dir_all(&opened).unwrap();
    rows
}

/// Whether the manifest of `backed` names the copy of the witness.
fn carries_the_copy(backed: &Backed) -> bool {
    backed
        .manifest
        .entries
        .iter()
        .any(|entry| entry.path == witness_entry())
}

/// A backup of a state root with the witness, asked for the copy, carries it under
/// `parts/serials.sqlite` with its rows, and a restore finds it there. The controls: the copy not
/// asked for, and a state root with no state file, carry no entry and give no copy. Break: carry
/// the copy where `What::witness` is false.
#[test]
fn an_archive_carries_the_copy_of_the_witness_where_asked_and_present() {
    for (witness, copy) in [(true, true), (true, false), (false, true)] {
        let (dir, what) = a_root(witness, copy);
        let archive = dir.path().join("backup.tar.gz");
        let backed = write(&what, &archive).unwrap();
        assert_eq!(
            carries_the_copy(&backed),
            witness && copy,
            "{witness} {copy}"
        );
        let staged = stage(&archive, "0.1.0", None).unwrap();
        match witness && copy {
            true => assert_eq!(copied_rows(&staged), [served(HOME, 100)]),
            false => assert_eq!(staged.witness_copy().unwrap(), None),
        }
    }
}

/// A row that the witness takes after the copy of the generations is in the copy: the copy is the
/// second snapshot, after them, so it holds a row at or past each serial that a carried generation
/// serves. Break: take the witness in the first snapshot, beside the accounts, and the row is
/// missing.
#[cfg(debug_assertions)]
#[test]
fn a_row_written_after_the_generations_is_in_the_copy() {
    let (dir, what) = a_root(true, true);
    let root = what.state_root.clone();
    hooks::AFTER_GENERATIONS.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            let store = crate::state_file::testing::witness(&root).unwrap();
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

/// A restore of an archive with the copy puts no file of it in place and lists none as replaced or
/// written, since the restore merges the copy. A stray copy that an older build placed under
/// `witness-copy/` stays with its octets. The control: the generations are replaced as before.
/// Break: place and list the entry as any other file.
#[test]
fn a_restore_places_no_file_of_the_copy() {
    for stray in [false, true] {
        let (dir, what) = a_root(true, true);
        let archive = dir.path().join("backup.tar.gz");
        write(&what, &archive).unwrap();
        let target = dir.path().join("target");
        std::fs::create_dir_all(target.join("generations/1")).unwrap();
        std::fs::write(target.join("generations/1/server.toml"), "old\n").unwrap();
        let older = target
            .join("witness-copy")
            .join(crate::older_build::SERIALS);
        if stray {
            std::fs::create_dir_all(older.parent().unwrap()).unwrap();
            std::fs::write(&older, b"left by an older build").unwrap();
        }
        let staged = stage(&archive, "0.1.0", None).unwrap();
        assert!(
            staged.witness_copy().unwrap().is_some(),
            "the archive carries the copy"
        );
        let replacing = would_replace(&staged, &target);
        assert!(
            replacing.contains(&target.join("generations/1/server.toml")),
            "{replacing:?}"
        );
        assert!(
            !replacing
                .iter()
                .any(|path| path.starts_with(target.join("parts"))),
            "{replacing:?}"
        );
        let written = put_in_place(&staged, &PinnedRoot::open(&target).unwrap()).unwrap();
        assert!(written.contains(&PathBuf::from("generations/current")));
        assert!(
            !written.iter().any(|path| path.starts_with("parts")),
            "{written:?}"
        );
        assert_eq!(
            std::fs::read_to_string(target.join("generations/1/server.toml")).unwrap(),
            "max_retries = 4\n"
        );
        match stray {
            true => assert_eq!(std::fs::read(&older).unwrap(), b"left by an older build"),
            false => assert!(!target.join("witness-copy").exists()),
        }
        assert!(!target.join("parts").exists());
        assert!(!target.join(crate::older_build::SERIALS).exists());
    }
}

/// A part past the build fails the backup, and writes no archive, so no archive leaves the copy out
/// for a cause that is no damage. The control: a state root with no state file gives an archive
/// with no copy and no word. Break: read a part past the build as damage, and leave it out.
#[test]
fn a_part_past_the_build_fails_the_backup() {
    let (dir, what) = a_root(true, true);
    rusqlite::Connection::open(what.state_root.join(sqlite_base::part::FILE))
        .unwrap()
        .execute_batch("UPDATE schema_parts SET version = 99 WHERE part = 'serials'")
        .unwrap();
    let archive = dir.path().join("backup.tar.gz");
    let error = write(&what, &archive).unwrap_err().to_string();
    assert!(error.contains("serials"), "{error}");
    assert!(!archive.exists());
    let (dir, what) = a_root(false, true);
    let archive = dir.path().join("backup.tar.gz");
    let backed = write(&what, &archive).unwrap();
    assert!(!carries_the_copy(&backed));
    assert_eq!(backed.witness_left_out, None);
}

/// A part that does not read stays out of the archive with why, and the backup goes on: a restore
/// would refuse a copy that it cannot read. The controls: a witness that reads goes in, and opens as
/// a restore opens it. Break: put the copy in with no check.
#[test]
fn a_part_that_does_not_read_stays_out_of_the_archive() {
    for damage in [
        None,
        Some("DELETE FROM store"),
        Some("ALTER TABLE witness DROP COLUMN zone_id"),
        Some("UPDATE witness SET apex = x'04484f4d45046172706100'"),
    ] {
        let (dir, what) = a_root(true, true);
        if let Some(edit) = damage {
            rusqlite::Connection::open(what.state_root.join(sqlite_base::part::FILE))
                .unwrap()
                .execute_batch(edit)
                .unwrap();
        }
        let archive = dir.path().join("backup.tar.gz");
        let backed = write(&what, &archive).unwrap();
        assert_eq!(carries_the_copy(&backed), damage.is_none(), "{damage:?}");
        let staged = stage(&archive, "0.1.0", None).unwrap();
        match damage {
            None => {
                assert_eq!(backed.witness_left_out, None);
                assert_eq!(copied_rows(&staged), [served(HOME, 100)]);
            }
            Some(edit) => {
                let why = backed.witness_left_out.expect("why the copy stays out");
                assert!(!why.is_empty(), "{edit}");
                assert_eq!(staged.witness_copy().unwrap(), None, "{edit}");
            }
        }
        assert!(
            !backed
                .manifest
                .entries
                .iter()
                .any(|entry| entry.path.starts_with("witness-copy")),
            "{damage:?}"
        );
    }
}

/// An archive that names the copy of the witness of an older build, in `witness-copy/`,
/// is refused at its stage, before any mark of a restore: this build restores no archive of a build
/// that kept the witness in a file of its own. The control: the archive as written stages. Break:
/// accept the old entry.
#[test]
fn an_archive_with_the_copy_of_an_older_build_is_refused() {
    let (dir, what) = a_root(true, true);
    let archive = dir.path().join("backup.tar.gz");
    let backed = write(&what, &archive).unwrap();
    let mut manifest = backed.manifest.clone();
    let mut planted = manifest
        .entries
        .iter()
        .find(|entry| entry.path == witness_entry())
        .expect("the copy")
        .clone();
    planted.path = Path::new("witness-copy").join(crate::older_build::SERIALS);
    manifest.entries.push(planted);
    let crafted = dir.path().join("crafted.tar.gz");
    super::tests::rewrite_with(&archive, &crafted, &manifest);
    let error = stage(&crafted, "0.1.0", None).unwrap_err().to_string();
    assert!(
        error.contains(&format!(
            "witness-copy/{} is the copy of the serial witness of an older build",
            crate::older_build::SERIALS
        )),
        "{error}"
    );
    stage(&archive, "0.1.0", None).unwrap();
}
