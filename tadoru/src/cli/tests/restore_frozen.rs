//! Task 18b of `docs/12-zone-replication/01-serial-witness.md`: `tadoru restore` holds each frozen
//! journal here to the rows of the serial witness after it, under the lock with `--yes` and before
//! its mark, and its dry run says what `--yes` refuses. The four kinds of frozen journal that a
//! restore meets, each past the reach of a thaw and with its control inside it, and one from a
//! state root whose manager does not open. The check itself is task 18a, in `config`.
#![cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]

use super::*;

/// A frozen journal that a restore meets, by what the running configuration makes of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// The running revision holds the zone, and a thaw takes it.
    Held,
    /// The running revision holds no such zone, and the journal stays.
    Orphan,
    /// A damaged frame follows the freeze.
    Damaged,
    /// A thaw waits for the next start.
    Waiting,
}

/// The rows of the witness here hold `home.arpa` at its first serial 1, and at `serial`.
#[cfg(debug_assertions)]
fn row_at(roots: &Roots, serial: u32) {
    let (store, _) = state::SerialWitness::open(&roots.state.path).unwrap();
    let mut row = store
        .read_all()
        .unwrap()
        .rows
        .into_iter()
        .find(|row| row.apex == b"\x04home\x04arpa\x00")
        .unwrap();
    row.serial = serial;
    store.write_row_as_is(&row).unwrap();
}

/// A node at revision 2, which imported `home-arpa` at serial 1 over revision 1, through one start,
/// and an archive of it. After the backup the zone is frozen at 1, as `kind` says, and the row of
/// its apex is put at `serial`.
#[cfg(debug_assertions)]
fn frozen(kind: Kind, serial: u32) -> (tempfile::TempDir, Roots, PathBuf) {
    let (dir, roots) = adopted();
    let file = zone_file(&dir, "home.zone", ZONE);
    import_zone(&roots, "home-arpa", Some("home.arpa"), &file).unwrap();
    super::witness_commands::a_start(&roots);
    let archive = dir.path().join("node.tar.gz");
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    freeze_zone(&roots, "home-arpa").unwrap();
    let journal = roots.state.path.join("zones/home-arpa/updates.jnl");
    match kind {
        Kind::Held => {}
        // No command deletes a frozen zone, so the zone is thawed, rolled back to the revision
        // before it, and its frozen journal put back by hand, as an old copy of the file.
        Kind::Orphan => {
            let bytes = std::fs::read(&journal).unwrap();
            thaw_zone(&roots, "home-arpa", config::ThawSerial::AsWritten).unwrap();
            rollback(&roots, 1).unwrap();
            std::fs::write(&journal, bytes).unwrap();
        }
        Kind::Damaged => {
            let mut bytes = std::fs::read(&journal).unwrap();
            bytes.extend_from_slice(&[0xff; 64]);
            std::fs::write(&journal, bytes).unwrap();
        }
        Kind::Waiting => {
            let records = roots.config.path.join("zones/home-arpa/records.zone");
            let edited = format!("{}new IN A 192.0.2.9\n", ZONE.replace("( 1 ", "( 2 "));
            std::fs::write(records, edited).unwrap();
            // The thaw is recorded, and its append fails, so the next start writes it.
            config::fail_next_thaw_append_for_tests();
            let waits = thaw_zone(&roots, "home-arpa", config::ThawSerial::AsWritten).unwrap_err();
            assert!(
                waits.contains("the next start, which writes the thaw"),
                "{waits}"
            );
        }
    }
    row_at(&roots, serial);
    (dir, roots, archive)
}

/// What a refused restore must leave: the pointer of the generations, the journal, and the files
/// of the config root.
fn kept(
    roots: &Roots,
) -> (
    Vec<u8>,
    Vec<u8>,
    std::collections::BTreeMap<PathBuf, Vec<u8>>,
) {
    (
        std::fs::read(roots.state.path.join("generations/current")).unwrap(),
        std::fs::read(roots.state.path.join("zones/home-arpa/updates.jnl")).unwrap(),
        digests_under(&roots.config.path),
    )
}

/// Each of the four kinds, frozen at 1 with the row 2^31 - 1 past it: no thaw frame from 1 passes
/// the row. The dry run says that `--yes` refuses, and `--yes` refuses with the zone before its
/// mark, and changes no pointer, journal or file of the config root. A damaged journal names the
/// cut and the statement first. The orphan runs where the manager of the check does not open. The
/// control: at 2^31 - 2 past it, a thaw passes the row, and the check takes it: the held zone
/// meets the refusal of a zone frozen here instead, and the restore of each of the others goes on.
/// Break: skip the check with `--yes`, or run it with the manager alone.
#[cfg(debug_assertions)]
#[test]
fn each_kind_of_frozen_journal_past_the_reach_of_a_thaw_refuses_the_restore() {
    let refusal = "zone home-arpa is frozen at serial 1 by its journal here";
    for kind in [Kind::Held, Kind::Orphan, Kind::Damaged, Kind::Waiting] {
        for past in [true, false] {
            let (_dir, roots, archive) = frozen(kind, 1 + (1 << 31) - if past { 1 } else { 2 });
            let before = kept(&roots);
            let mut report = Vec::new();
            restore_reporting(&roots, &archive, None, false, "0.1.0", &mut report).unwrap();
            let previewed = String::from_utf8(report).unwrap();
            assert_eq!(
                previewed.contains(&format!("with --yes, this restore is refused: {refusal}")),
                past,
                "{kind:?} {past}: {previewed}"
            );
            if kind == Kind::Orphan {
                super::super::restore_witness::NO_MANAGER.with(|no| no.set(true));
            }
            let run = restore(&roots, &archive, None, true, "0.1.0");
            // The check took the hook, so the orphan ran with no manager (R-B9A-001). The other
            // kinds never set it.
            assert!(
                !super::super::restore_witness::NO_MANAGER.with(std::cell::Cell::get),
                "{kind:?} {past}: the check read the hook"
            );
            super::super::restore_witness::NO_MANAGER.with(|no| no.set(false));
            match (past, kind) {
                (true, _) => {
                    let error = run.unwrap_err();
                    assert!(error.contains(refusal), "{kind:?}: {error}");
                    assert_eq!(
                        error.contains("before a damaged frame")
                            && error.contains("tadoru zone journal cut home-arpa")
                            && error.contains("settle-freeze home-arpa --frozen-at 1"),
                        kind == Kind::Damaged,
                        "{kind:?}: {error}"
                    );
                    assert!(!state::backup::unfinished(&roots.state.path), "{kind:?}");
                    assert!(kept(&roots) == before, "{kind:?} changed a file");
                }
                (false, Kind::Held) => {
                    let error = run.unwrap_err();
                    assert!(!error.contains(refusal), "{error}");
                    assert!(error.contains("thaw it first with tadoru zone thaw home-arpa"));
                    assert!(kept(&roots) == before, "{kind:?} changed a file");
                }
                (false, _) => run.unwrap_or_else(|error| panic!("{kind:?}: {error}")),
            }
        }
    }
}
