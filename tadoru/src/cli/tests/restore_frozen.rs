//! `tadoru restore` holds each frozen journal here to the rows of the serial witness after it,
//! under the lock with `--yes` and before its mark, and its dry run says what `--yes` refuses. The
//! four kinds of frozen journal that a restore meets, each past the reach of a thaw and with its
//! control inside it, and one from a state root whose manager does not open. The check itself is in
//! `config`.

use super::*;
#[cfg(debug_assertions)]
use crate::cli::archive::backup;
#[cfg(debug_assertions)]
use crate::cli::config_command::rollback;
#[cfg(debug_assertions)]
use crate::cli::restore::{restore, restore_reporting};
#[cfg(debug_assertions)]
use crate::cli::zone_command::{freeze_zone, thaw_zone};
#[cfg(debug_assertions)]
use dns_proto::Serial;

/// A frozen journal that a restore meets, by what the running configuration makes of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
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
    let store = state::testing::witness(&roots.state.path).unwrap();
    let mut row = store
        .read_all()
        .unwrap()
        .rows
        .into_iter()
        .find(|row| row.apex == b"\x04home\x04arpa\x00")
        .unwrap();
    row.serial = Serial::new(serial);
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
    // Tried again while a forked child of another test holds the lock of the state root for a
    // moment.
    let backed_up = || backup(&roots, Some(archive.clone()), false, None, "0.1.0");
    crate::cli::tests::retried(backed_up).unwrap();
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

/// The octets of the state file of `roots`, which holds the ledger, and of its log, which a dry
/// run leaves as they were.
fn ledger_octets(roots: &Roots) -> Vec<Option<Vec<u8>>> {
    ["", "-wal"]
        .iter()
        .map(|side| {
            std::fs::read(
                roots
                    .state
                    .path
                    .join(format!("{}{side}", state::STATE_FILE)),
            )
            .ok()
        })
        .collect()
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
            // A preview that says a refusal of --yes does not ask for that run.
            assert_eq!(
                previewed.contains("Run it again with --yes"),
                !previewed.contains("with --yes, this restore is refused"),
                "{kind:?} {past}: {previewed}"
            );
            if kind == Kind::Orphan {
                super::super::restore_witness::NO_MANAGER.with(|no| no.set(true));
            }
            let run = restore(&roots, &archive, None, true, "0.1.0");
            // The check took the hook, so the orphan ran with no manager. The other kinds never set
            // it.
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

/// Inside the reach of a thaw, the dry run says what `--yes` then does with each kind of frozen
/// journal, as the run judges it: the orphan, the damaged journal and the waiting thaw each say
/// that the restore goes on, and none says that it is refused, and `--yes` goes on. The control:
/// the held zone says that `--yes` refuses, and `--yes` refuses. The lines are in the report of the
/// dry run, and the dry run changes no octet of the ledger of the node. Breaks run: judge the dry
/// run from the files alone, and the orphan and the waiting thaw say that `--yes` refuses; judge it
/// with a manager over the ledger in place, and its octets change.
#[cfg(debug_assertions)]
#[test]
fn the_dry_run_says_what_yes_does_with_each_frozen_journal() {
    let refused = "with --yes, this restore is refused: zone home-arpa is frozen at serial 1";
    for kind in [Kind::Held, Kind::Orphan, Kind::Damaged, Kind::Waiting] {
        let (_dir, roots, archive) = frozen(kind, 1);
        let before = ledger_octets(&roots);
        let mut report = Vec::new();
        restore_reporting(&roots, &archive, None, false, "0.1.0", &mut report).unwrap();
        let previewed = String::from_utf8(report).unwrap();
        assert!(
            ledger_octets(&roots) == before,
            "{kind:?}: the ledger changed"
        );
        let goes_on = previewed
            .lines()
            .filter(|line| line.contains("zone home-arpa") && line.contains("The restore goes on"))
            .count();
        assert!(
            !previewed.contains("does not say which zone it holds"),
            "{kind:?}: {previewed}"
        );
        let held = kind == Kind::Held;
        assert_eq!(previewed.contains(refused), held, "{kind:?}: {previewed}");
        assert_eq!(goes_on, usize::from(!held), "{kind:?}: {previewed}");
        let run = restore(&roots, &archive, None, true, "0.1.0");
        assert_eq!(run.is_err(), held, "{kind:?}: {run:?}");
        if let Err(error) = run {
            assert!(
                error.contains("thaw it first with tadoru zone thaw home-arpa"),
                "{error}"
            );
        }
    }
}

/// The dry run of `roots` with `archive`, as its report.
#[cfg(debug_assertions)]
pub(super) fn previewed(roots: &Roots, archive: &Path) -> String {
    let mut report = Vec::new();
    restore_reporting(roots, archive, None, false, "0.1.0", &mut report).unwrap();
    String::from_utf8(report).unwrap()
}

/// The words of a frozen journal that a refused dry run of the witness names from its file.
const UNJUDGED: &str = "zone home-arpa is frozen at serial 1 by its journal here. With --yes, the \
                        refusal above stops this restore before it judges that journal";

/// Where the dry run of the witness refuses, here for a row of the witness past the bound, the run
/// with `--yes` stops there before it judges a frozen journal. So the dry run names each of the
/// orphan, the damaged journal and the waiting thaw from its file, with words that say so, and none
/// says that the restore goes on; `--yes` is refused. The control: with the row inside the bound,
/// the preflight passes, and each says that the restore goes on. Breaks run: judge the journals
/// after a refused dry run over its scratch ledger, and the orphan says that the restore goes on;
/// leave them unnamed after a refusal, and the zone is not named.
#[cfg(debug_assertions)]
#[test]
fn a_refused_dry_run_of_the_witness_says_no_frozen_journal_goes_on() {
    for kind in [Kind::Orphan, Kind::Damaged, Kind::Waiting] {
        for refused in [true, false] {
            let serial = if refused { 1 + (1 << 31) } else { 1 };
            let (_dir, roots, archive) = frozen(kind, serial);
            let said = previewed(&roots, &archive);
            let case = format!("{kind:?} {refused}: {said}");
            assert_eq!(said.contains(UNJUDGED), refused, "{case}");
            assert_eq!(!said.contains("The restore goes on"), refused, "{case}");
            assert_eq!(
                restore(&roots, &archive, None, true, "0.1.0").is_err(),
                refused,
                "{case}"
            );
        }
    }
}

/// A held journal where `state.sqlite` is a link: the dry run of the witness refuses before it
/// copies the ledger, so no judgment reads a missing scratch ledger. The dry run names the zone
/// from its file, with no line that the state root does not say which zone it holds. The control:
/// with the store a file, the dry run says that `--yes` refuses for the held zone. The breaks of
/// the test above fail this one too.
#[cfg(debug_assertions)]
#[test]
fn a_dry_run_over_a_linked_witness_names_the_held_zone() {
    for linked in [true, false] {
        let (dir, roots, archive) = frozen(Kind::Held, 1);
        let store = roots.state.path.join(state::STATE_FILE);
        if linked {
            let aside = dir.path().join("elsewhere.sqlite");
            std::fs::rename(&store, &aside).unwrap();
            std::os::unix::fs::symlink(&aside, &store).unwrap();
        }
        let said = previewed(&roots, &archive);
        assert!(!said.contains("does not say which zone it holds"), "{said}");
        assert_eq!(said.contains(UNJUDGED), linked, "{linked}: {said}");
        let judged = "with --yes, this restore is refused: zone home-arpa is frozen at serial 1, \
                      and a restore would leave its files";
        assert_eq!(said.contains(judged), !linked, "{linked}: {said}");
    }
}

/// A node at revision 3, which imported `home-arpa` and `lab-test` at serial 1, through one start,
/// and an archive of it. After the backup both zones are frozen at 1: `home-arpa` is held, or
/// damaged where `damaged` says, with the row of its apex at `serial`; and a thaw of `lab-test`
/// waits for the next start, inside the reach of a thaw.
#[cfg(debug_assertions)]
fn two_frozen(damaged: bool, serial: u32) -> (tempfile::TempDir, Roots, PathBuf) {
    let (dir, roots) = adopted();
    let home = zone_file(&dir, "home.zone", ZONE);
    import_zone(&roots, "home-arpa", Some("home.arpa"), &home).unwrap();
    let lab = zone_file(&dir, "lab.zone", ZONE);
    import_zone(&roots, "lab-test", Some("lab.test"), &lab).unwrap();
    super::witness_commands::a_start(&roots);
    let archive = dir.path().join("node.tar.gz");
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    freeze_zone(&roots, "home-arpa").unwrap();
    freeze_zone(&roots, "lab-test").unwrap();
    if damaged {
        let journal = roots.state.path.join("zones/home-arpa/updates.jnl");
        let mut bytes = std::fs::read(&journal).unwrap();
        bytes.extend_from_slice(&[0xff; 64]);
        std::fs::write(&journal, bytes).unwrap();
    }
    let records = roots.config.path.join("zones/lab-test/records.zone");
    let edited = format!("{}new IN A 192.0.2.9\n", ZONE.replace("( 1 ", "( 2 "));
    std::fs::write(records, edited).unwrap();
    config::fail_next_thaw_append_for_tests();
    let waits = thaw_zone(&roots, "lab-test", config::ThawSerial::AsWritten).unwrap_err();
    assert!(
        waits.contains("the next start, which writes the thaw"),
        "{waits}"
    );
    row_at(&roots, serial);
    (dir, roots, archive)
}

/// The words of the waiting thaw of `lab-test` that a refusal above leaves unjudged.
const LAB_UNJUDGED: &str = "zone lab-test is frozen at serial 1 by its journal here. With --yes, \
                            the refusal above stops this restore before it judges that journal";

/// With two frozen journals, the run with `--yes` judges none past the first refusal. Where
/// `home-arpa` refuses, damaged and past the reach of a thaw, or held, or where an entry that is
/// neither a file nor a directory stops the sweep, the dry run gives the waiting thaw of `lab-test`
/// the words of a refusal above, never that the restore goes on, and `--yes` is refused. The
/// control: `home-arpa` damaged inside the reach, so `lab-test` says that the restore goes on, and
/// `--yes` goes on. Breaks run: judge past a refusal of a journal, and the held case says that the
/// restore goes on; judge past a sweep blocker, and the blocker case says so; judge past a journal
/// beyond the reach of a thaw, and that case says so.
#[cfg(debug_assertions)]
#[test]
fn a_dry_run_judges_no_frozen_journal_past_a_refusal() {
    let past = 1 + (1 << 31) - 1;
    // (the case, damaged, the row of home.arpa, a sweep blocker, refused)
    for (case, damaged, serial, blocked, refused) in [
        ("past the reach", true, past, false, true),
        ("held", false, 1, false, true),
        ("a sweep blocker", true, 1, true, true),
        ("control", true, 1, false, false),
    ] {
        let (_dir, roots, archive) = two_frozen(damaged, serial);
        if blocked {
            let going = roots.state.path.join("generations/999");
            std::fs::create_dir_all(&going).unwrap();
            std::os::unix::fs::symlink("/nowhere", going.join("link")).unwrap();
        }
        let said = previewed(&roots, &archive);
        let lab: Vec<&str> = said
            .lines()
            .filter(|line| line.contains("zone lab-test"))
            .collect();
        assert_eq!(lab.len(), 1, "{case}: {said}");
        assert_eq!(lab[0].starts_with(LAB_UNJUDGED), refused, "{case}: {said}");
        assert_eq!(
            !lab[0].contains("The restore goes on"),
            refused,
            "{case}: {said}"
        );
        assert_eq!(
            !said.contains("The restore goes on"),
            refused,
            "{case}: {said}"
        );
        let run = restore(&roots, &archive, None, true, "0.1.0");
        assert_eq!(run.is_err(), refused, "{case}: {run:?}");
    }
}

/// A node that imported `home-arpa` at serial 1 over revision 1, through one start, then froze
/// it, thawed it and rolled back to revision 1, with the frozen journal put back by hand and a
/// damaged frame after the freeze: the running revision holds no such zone. Its archive is of
/// revision 2, which holds the zone, where `restored_holds` says, and else of revision 1, taken
/// before the import.
#[cfg(debug_assertions)]
fn damaged_orphan(restored_holds: bool) -> (tempfile::TempDir, Roots, PathBuf) {
    let (dir, roots) = adopted();
    let archive = dir.path().join("node.tar.gz");
    if !restored_holds {
        backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    }
    let file = zone_file(&dir, "home.zone", ZONE);
    import_zone(&roots, "home-arpa", Some("home.arpa"), &file).unwrap();
    super::witness_commands::a_start(&roots);
    if restored_holds {
        backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    }
    freeze_zone(&roots, "home-arpa").unwrap();
    let journal = roots.state.path.join("zones/home-arpa/updates.jnl");
    let mut bytes = std::fs::read(&journal).unwrap();
    thaw_zone(&roots, "home-arpa", config::ThawSerial::AsWritten).unwrap();
    rollback(&roots, 1).unwrap();
    bytes.extend_from_slice(&[0xff; 64]);
    std::fs::write(&journal, bytes).unwrap();
    (dir, roots, archive)
}

/// A damaged frozen journal of a zone that neither the running revision nor the restored one holds
/// says that the restore goes on and the journal stays, and that a zone made again at that id
/// stops, in the dry run and with `--yes`. It does not say that the start stops the zone, since no
/// start reads it. The control: an archive whose revision holds the zone says that the start stops
/// the zone. Break: the words of a held zone for every damaged journal, and the first case says
/// that the start stops the zone.
#[cfg(debug_assertions)]
#[test]
fn a_damaged_journal_of_no_zone_says_what_the_start_does_with_it() {
    let stops = "ends in the freeze at serial 1 before a damaged frame, so the start stops the \
                 zone. The restore goes on. After it, no journal command and no thaw takes that \
                 journal. With the server stopped, give `zones/home-arpa/updates.jnl` in the state \
                 root another name";
    let stays = "ends in the freeze at serial 1 before a damaged frame, and the restored revision \
                 holds no such zone. The restore goes on, the journal stays, and a zone made again \
                 at that id stops";
    for restored_holds in [false, true] {
        let (_dir, roots, archive) = damaged_orphan(restored_holds);
        let said = previewed(&roots, &archive);
        let (expected, other) = match restored_holds {
            true => (stops, stays),
            false => (stays, stops),
        };
        assert!(said.contains(expected), "{restored_holds}: {said}");
        assert!(!said.contains(other), "{restored_holds}: {said}");
        let mut report = Vec::new();
        restore_reporting(&roots, &archive, None, true, "0.1.0", &mut report)
            .unwrap_or_else(|error| panic!("{restored_holds}: {error}"));
        let run = String::from_utf8(report).unwrap();
        assert!(run.contains(expected), "{restored_holds}: {run}");
        assert!(!run.contains(other), "{restored_holds}: {run}");
        assert!(
            roots
                .state
                .path
                .join("zones/home-arpa/updates.jnl")
                .exists(),
            "{restored_holds}: the journal stays"
        );
    }
}

/// Where the dry run cannot write its scratch copies, as on a full staging disk, it says so of the
/// serial witness and of each frozen journal, in one wording that names the staging directory in
/// the state root, and that it could not judge them. No line says that a refusal stops `--yes`, and
/// `--yes`, which makes no such copy, goes on. The copies of the ledgers and the copy of the
/// ledger here alone, in `here/state.sqlite`, give the same lines. The control: with room for the
/// copies, the orphan says that the restore goes on. Breaks run: take the failed copy for a refusal
/// of the witness, or for a store of the node, and the journal gets the words of a refusal above.
#[cfg(debug_assertions)]
#[test]
fn a_dry_run_with_no_room_for_its_copies_judges_nothing() {
    let place = "could not write its scratch copies in the staging directory, a folder in the \
                 state root that the restore removes";
    let unwritten = "zone home-arpa is frozen at serial 1 by its journal here. The dry run could \
                     not write its scratch copies";
    for taken in [Some("here"), Some("here/state.sqlite"), None] {
        let (_dir, roots, archive) = frozen(Kind::Orphan, 1);
        super::super::restore_witness::NO_ROOM.with(|no| no.set(taken));
        let said = previewed(&roots, &archive);
        assert_eq!(
            super::super::restore_witness::NO_ROOM.with(std::cell::Cell::get),
            None,
            "{taken:?}: the dry run read the hook"
        );
        let room = taken.is_none();
        let placed: Vec<&str> = said.lines().filter(|line| line.contains(place)).collect();
        assert_eq!(placed.len(), if room { 0 } else { 2 }, "{taken:?}: {said}");
        assert_eq!(said.contains(unwritten), !room, "{taken:?}: {said}");
        assert!(
            placed.iter().all(|line| !line.starts_with("with --yes")),
            "{taken:?}: {said}"
        );
        assert!(!said.contains(UNJUDGED), "{taken:?}: {said}");
        assert_eq!(
            said.contains("The restore goes on"),
            room,
            "{taken:?}: {said}"
        );
        restore(&roots, &archive, None, true, "0.1.0")
            .unwrap_or_else(|error| panic!("{taken:?}: {error}"));
    }
}

/// When the archive of [`orphan_or_waiting`] is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ArchiveAt {
    /// At revision 1, before the zone: the restored revision holds no such zone.
    BeforeZone,
    /// At revision 2, with the zone and before the freeze, so its ledger holds no row of the
    /// journal that the freeze makes.
    WithZone,
    /// At revision 2, after the freeze, so its ledger holds the history of the journal.
    AfterFreeze,
    /// Last, at the running revision itself.
    Last,
}

/// A node that made `home-arpa` at serial 1 over revision 1, with updates allowed from
/// 192.0.2.1, through one start, and froze it, as `kind` says: an orphan, thawed and rolled back to
/// revision 1 with the frozen journal put back by hand, or a thaw that waits for the start. Its
/// archive is written at `at`.
#[cfg(debug_assertions)]
pub(super) fn orphan_or_waiting(kind: Kind, at: ArchiveAt) -> (tempfile::TempDir, Roots, PathBuf) {
    let (dir, roots) = adopted();
    let archive = dir.path().join("node.tar.gz");
    let back_up = || backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    if at == ArchiveAt::BeforeZone {
        back_up();
    }
    let file = |name: &str, content: &str| config::Payload::CreateFile {
        path: PathBuf::from(format!("zones/home-arpa/{name}")),
        content: content.into(),
    };
    open(&roots)
        .unwrap()
        .submit(
            config::Command {
                id: config::CommandId::new("home-arpa-add-zone").unwrap(),
                origin: config::ChangeOrigin::Filesystem,
authority: tadoru_core::rights::Authority::Server,
acting: tadoru_core::Acting::server(),
                revision: None,
                payload: config::Payload::Batch(vec![
                    file(
                        "zone.toml",
                        "name = \"home.arpa\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n[[update.allow]]\n\
                         from = [\"192.0.2.1\"]\nnames = [\"*.home.arpa\"]\ntypes = [\"A\"]\n",
                    ),
                    file("records.zone", ZONE),
                ]),
            },
            UnixSeconds::new(150),
        )
        .unwrap();
    super::witness_commands::a_start(&roots);
    if at == ArchiveAt::WithZone {
        back_up();
    }
    freeze_zone(&roots, "home-arpa").unwrap();
    if at == ArchiveAt::AfterFreeze {
        back_up();
    }
    let journal = roots.state.path.join("zones/home-arpa/updates.jnl");
    match kind {
        Kind::Orphan => {
            let bytes = std::fs::read(&journal).unwrap();
            thaw_zone(&roots, "home-arpa", config::ThawSerial::AsWritten).unwrap();
            rollback(&roots, 1).unwrap();
            std::fs::write(&journal, bytes).unwrap();
        }
        Kind::Waiting => {
            let records = roots.config.path.join("zones/home-arpa/records.zone");
            let edited = format!("{}new IN A 192.0.2.9\n", ZONE.replace("( 1 ", "( 2 "));
            std::fs::write(records, edited).unwrap();
            config::fail_next_thaw_append_for_tests();
            thaw_zone(&roots, "home-arpa", config::ThawSerial::AsWritten).unwrap_err();
        }
        Kind::Held | Kind::Damaged => unreachable!("{kind:?}"),
    }
    if at == ArchiveAt::Last {
        back_up();
    }
    (dir, roots, archive)
}

/// The warnings of an orphan journal and of a thaw that waits follow the revision that the restore
/// puts back, in the dry run and with `--yes`. Where the restored revision holds the zone, they say
/// what the start after the restore does, and a start then does it: with an archive taken after the
/// freeze, whose ledger holds the history of the journal, it serves the zone frozen at serial 1,
/// and an update is refused as frozen; with one taken before the freeze, it stops the zone until
/// `tadoru zone journal settle-freeze` states the freeze, and an update is refused as stopped. The
/// controls: a restored revision with no such zone says that the journal stays. Break: the words of
/// the running revision alone, and the zone that the restored revision holds is named as one made
/// again. The archive of the running revision itself, whose record holds the thaw that waits,
/// refuses the restore before its mark (the test below).
#[cfg(debug_assertions)]
#[test]
fn an_orphan_or_a_waiting_thaw_says_what_the_restored_revision_does() {
    let served = "The restored revision holds the zone: the start after the restore serves it \
                  frozen where the restored ledger holds the history of that journal, and else the \
                  start stops the zone until tadoru zone journal settle-freeze home-arpa states its \
                  freeze. The restore goes on";
    let thawless = "The restored revision holds the zone and not that thaw: the start after the \
                    restore serves it frozen where the restored ledger holds the history of that \
                    journal, and else the start stops the zone until tadoru zone journal \
                    settle-freeze home-arpa states its freeze. The restore goes on";
    let stays = "and the journal stays: a zone made again at that id is served frozen where the \
                 restored ledger holds the history of that journal, and else the start stops the \
                 zone until tadoru zone journal settle-freeze home-arpa states its freeze";
    for (kind, at, said_of) in [
        (Kind::Orphan, ArchiveAt::AfterFreeze, served),
        (Kind::Orphan, ArchiveAt::WithZone, served),
        (Kind::Orphan, ArchiveAt::BeforeZone, stays),
        (Kind::Waiting, ArchiveAt::AfterFreeze, thawless),
        (Kind::Waiting, ArchiveAt::WithZone, thawless),
        (Kind::Waiting, ArchiveAt::BeforeZone, stays),
    ] {
        let (_dir, roots, archive) = orphan_or_waiting(kind, at);
        let case = format!("{kind:?} {at:?}");
        let said = previewed(&roots, &archive);
        let lines: Vec<&str> = said
            .lines()
            .filter(|line| line.contains("zone home-arpa"))
            .collect();
        assert_eq!(lines.len(), 1, "{case}: {said}");
        assert!(lines[0].ends_with(said_of), "{case}: {said}");
        let mut report = Vec::new();
        restore_reporting(&roots, &archive, None, true, "0.1.0", &mut report)
            .unwrap_or_else(|error| panic!("{case}: {error}"));
        let run = String::from_utf8(report).unwrap();
        assert!(
            run.lines()
                .any(|line| line.contains("zone home-arpa") && line.ends_with(said_of)),
            "{case}: {run}"
        );
        let frozen = zone_store::journal::frozen_zones(&roots.state.path)
            .unwrap()
            .into_iter()
            .any(|(zone, _)| zone.as_str() == "home-arpa");
        assert!(frozen, "{case}: the journal still ends in the freeze");
        if at == ArchiveAt::BeforeZone {
            continue;
        }
        let (manager, live) = started(&roots);
        let snapshot = live.snapshot();
        let zone = snapshot
            .zones
            .iter()
            .find(|zone| zone.id().as_str() == "home-arpa")
            .unwrap_or_else(|| panic!("{case}: the zone is served"));
        let refused = manager
            .zones()
            .submit_update(
                an_update(&format!("{kind:?}-{at:?}-update")),
                UnixSeconds::new(300),
            )
            .unwrap_err();
        match at {
            ArchiveAt::AfterFreeze => {
                assert_eq!(
                    zone.frozen().map(|frozen| frozen.serial),
                    Some(Serial::new(1)),
                    "{case}"
                );
                assert!(
                    matches!(refused, config::UpdateFailed::Frozen { .. }),
                    "{case}: {refused:?}"
                );
            }
            _ => {
                let stopped = zone.stopped().unwrap_or_default();
                assert!(
                    stopped.contains("tadoru zone journal settle-freeze --not-frozen home-arpa"),
                    "{case}: {stopped}"
                );
                assert!(
                    refused.to_string().contains("is stopped"),
                    "{case}: {refused:?}"
                );
            }
        }
    }
}

/// A start as [`super::witness_commands::a_start`] runs it, which gives its manager and what it
/// published.
#[cfg(debug_assertions)]
fn started(roots: &Roots) -> (ConfigManager, std::sync::Arc<settings::Live>) {
    config::make_roots(roots).unwrap();
    let _claim = crate::cli::tests::held_as_server(&roots.state.path);
    let now = state::backup::now();
    let live = std::sync::Arc::new(settings::Live::starting());
    let manager = ConfigManager::open(roots)
        .unwrap()
        .with_live(std::sync::Arc::clone(&live));
    manager.witness().open_witness(now).unwrap();
    manager.recover(now).unwrap();
    let running = manager.generations().current().unwrap().unwrap();
    let snapshot = manager.snapshot_of(running).unwrap();
    manager
        .zones()
        .replay_and_publish(snapshot, |snapshot| {
            live.publish(snapshot);
            Ok::<(), config::CommandError>(())
        })
        .unwrap();
    (manager, live)
}

/// An update of `home.arpa` from 192.0.2.1 that adds `a.home.arpa` A 192.0.2.1, under `id`.
fn an_update(id: &str) -> config::Command {
    an_update_of(id, b'a')
}

/// An update of `home.arpa` from 192.0.2.1 that adds `<label>.home.arpa` A 192.0.2.1, under `id`.
fn an_update_of(id: &str, label: u8) -> config::Command {
    let wire = b"\x04home\x04arpa\x00";
    let mut bytes = vec![0x12, 0x34, 0x28, 0x00, 0, 1, 0, 0, 0, 1, 0, 0];
    bytes.extend_from_slice(wire);
    bytes.extend_from_slice(&[0, 6, 0, 1, 1, label]);
    bytes.extend_from_slice(wire);
    bytes.extend_from_slice(&[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 1]);
    config::Command {
        id: config::CommandId::new(id).unwrap(),
        origin: config::ChangeOrigin::DynamicUpdate {
            zone: "home-arpa".into(),
        },
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: config::Payload::ZoneUpdate {
            zone: zone::ZoneId::new("home-arpa").unwrap(),
            update: dns_proto::Update::parse(&bytes).unwrap().into_owned(),
            sender: zone::Sender::new(
                std::net::IpAddr::from([192, 0, 2, 1]),
                zone::Transport::Stream,
            ),
            transport: tadoru_core::Transport::Tcp,
        },
    }
}

/// The revision that `archive` puts back.
fn revision_of(archive: &Path) -> u64 {
    state::backup::manifest_of(archive)
        .unwrap()
        .revision
        .value()
}

/// Whether the state root of `roots` holds the mark of an unfinished restore.
fn marked(roots: &Roots) -> bool {
    state::backup::unfinished(&roots.state.path)
}

/// A change of the configuration of `roots` that makes a revision, under `id`.
#[cfg(debug_assertions)]
fn a_change(roots: &Roots, id: &str) {
    open(roots)
        .unwrap()
        .submit(
            config::Command {
                id: config::CommandId::new(id).unwrap(),
                origin: config::ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: config::Payload::CreateFile {
                    path: PathBuf::from(format!("{id}.md")),
                    content: "# a note\n".into(),
                },
            },
            UnixSeconds::new(200),
        )
        .unwrap();
}

/// A restore whose revision records a thaw that the journal here does not hold is refused before
/// its mark, in the dry run and with `--yes`, where a journal of the zone is here:
/// - on the node where the append of the thaw failed, an archive of that revision says to start
///   the server first, and changes nothing; after a start appends the thaw, the same archive
///   restores, and the mark clears.
///
/// A machine with no journal of the zone takes the archive: the same archive restores on
/// a new machine, and so does one of that revision taken after the append. The zone starts from its
/// restored files, no thaw waits after the restore, a change of the configuration lands, and a
/// start runs.
///
/// Breaks run: no check with `--yes`, and the restore stops after its files with its mark; the
/// revision of a restore held to a thaw with no journal, and the new machine strands.
#[cfg(debug_assertions)]
#[test]
fn a_thaw_that_no_journal_here_holds_refuses_the_restore_before_its_mark() {
    let start_first = "its journal here does not hold that thaw yet, so the restore could not \
                       record its revision. Start the server first, so that it appends the thaw, \
                       then restore. Nothing was replaced";
    let (dir, roots, archive) = orphan_or_waiting(Kind::Waiting, ArchiveAt::Last);
    let refused = format!(
        "zone home-arpa: revision {} of this archive thaws the zone",
        revision_of(&archive)
    );

    // The node of the thaw that waits, with its journal.
    let said = previewed(&roots, &archive);
    assert!(
        said.contains(&format!("with --yes, this restore is refused: {refused}")),
        "{said}"
    );
    assert!(said.contains(start_first), "{said}");
    assert!(!said.contains("The restore goes on"), "{said}");
    assert!(!said.contains("Run it again with --yes"), "{said}");
    let before = kept(&roots);
    let error = restore(&roots, &archive, None, true, "0.1.0").unwrap_err();
    assert!(
        error.contains(&refused) && error.contains(start_first),
        "{error}"
    );
    assert!(!marked(&roots), "the restore wrote its mark");
    assert!(kept(&roots) == before, "the restore changed a file");

    // A new machine, with no journal of the zone, takes the same archive.
    restores_on_a_new_machine(&archive);

    // A start appends the thaw. An archive of the same revision, taken after the append, restores
    // on a new machine too, and the first archive restores on its node, which holds the thaw now.
    super::witness_commands::a_start(&roots);
    let appended = dir.path().join("appended.tar.gz");
    backup(&roots, Some(appended.clone()), false, None, "0.1.0").unwrap();
    assert_eq!(revision_of(&appended), revision_of(&archive));
    restores_on_a_new_machine(&appended);
    restore(&roots, &archive, None, true, "0.1.0").unwrap();
    assert!(!marked(&roots));
}

/// `archive` restores onto an empty state root with no thaw that waits after it, a change of the
/// configuration lands, and a start runs. The start stops the zone as for any journal that is
/// gone, until `tadoru zone journal settle-freeze` states its freeze (and the witness of a restore
/// onto a new machine is fenced, as ever).
#[cfg(debug_assertions)]
fn restores_on_a_new_machine(archive: &Path) {
    let new = tempfile::tempdir().unwrap();
    let fresh = super::restore_witness::empty_roots(new.path());
    let said = previewed(&fresh, archive);
    assert!(!said.contains("this restore is refused"), "{said}");
    restore(&fresh, archive, None, true, "0.1.0").unwrap_or_else(|error| panic!("{error}"));
    assert!(!marked(&fresh));
    assert!(
        open(&fresh)
            .unwrap()
            .zones()
            .waiting_thaw()
            .unwrap()
            .is_none(),
        "a thaw waits after the restore"
    );
    a_change(&fresh, "after-the-restore");
    let (_manager, live) = started(&fresh);
    let snapshot = live.snapshot();
    let zone = snapshot
        .zones
        .iter()
        .find(|zone| zone.id().as_str() == "home-arpa")
        .unwrap_or_else(|| panic!("the zone is served"));
    let stopped = zone.stopped().unwrap_or_default();
    assert!(
        stopped.contains("the journal of zone home-arpa is gone")
            && stopped.contains("tadoru zone journal sett"),
        "{stopped}"
    );
}

/// "Start the server first" is said only where a start here appends this very thaw. A damaged frame
/// after the freeze stops the append, and so does the thaw of another node at the same sequence and
/// serial: each gives the words of another archive, and the restore is refused before its mark. The
/// control is the clean waiting thaw of the test above, which restores after one start. Break: the
/// old test of the zone and the freeze alone, and both say to start the server first.
#[cfg(debug_assertions)]
#[test]
fn a_thaw_that_a_start_cannot_append_gives_the_words_of_another_archive() {
    let other = "and a start here cannot append it, so the restore could not record its \
                 revision. Restore an archive of a revision made after that thaw, or of one from \
                 before it. A machine that holds no journal of the zone, such as a new one, takes \
                 this archive";
    // A damaged frame after the freeze of the thaw that waits.
    let (_dir, roots, archive) = orphan_or_waiting(Kind::Waiting, ArchiveAt::Last);
    let journal = roots.state.path.join("zones/home-arpa/updates.jnl");
    let mut bytes = std::fs::read(&journal).unwrap();
    bytes.extend_from_slice(&[0xff; 64]);
    std::fs::write(&journal, bytes).unwrap();
    let said = previewed(&roots, &archive);
    assert!(said.contains(other), "damaged: {said}");
    assert!(!said.contains("Start the server first"), "damaged: {said}");
    let error = restore(&roots, &archive, None, true, "0.1.0").unwrap_err();
    assert!(error.contains(other), "damaged: {error}");
    assert!(!marked(&roots));
    // The thaw of another node at the same sequence and serial.
    let (_dir, roots, _archive) = orphan_or_waiting(Kind::Waiting, ArchiveAt::Last);
    let (_other_dir, _other, foreign) = orphan_or_waiting(Kind::Waiting, ArchiveAt::Last);
    let said = previewed(&roots, &foreign);
    assert!(said.contains(other), "foreign: {said}");
    assert!(!said.contains("Start the server first"), "foreign: {said}");
    let error = restore(&roots, &foreign, None, true, "0.1.0").unwrap_err();
    assert!(error.contains(other), "foreign: {error}");
    assert!(!marked(&roots));
}

/// A refusal of the check of the thaws that names no zone, here a record of the restored revision
/// that does not read, stops the dry run there too: no frozen journal is judged after it, and none
/// says that the restore goes on. The control: with a record that reads, the orphan says that the
/// restore goes on. Break: leave the ledger of the dry run settled after a refusal with no zone,
/// and the orphan says that the restore goes on.
#[cfg(debug_assertions)]
#[test]
fn a_record_that_does_not_read_stops_the_dry_run_before_the_frozen_journals() {
    for unread in [true, false] {
        let (_dir, roots, archive) = frozen(Kind::Orphan, 1);
        super::super::restore_witness::UNREAD_RECORD.with(|hook| hook.set(unread));
        let said = previewed(&roots, &archive);
        assert!(
            !super::super::restore_witness::UNREAD_RECORD.with(std::cell::Cell::get),
            "the dry run read the hook"
        );
        assert_eq!(
            said.contains(
                "with --yes, this restore is refused: the restore could not read the record"
            ),
            unread,
            "{unread}: {said}"
        );
        assert_eq!(
            said.contains("The restore goes on"),
            !unread,
            "{unread}: {said}"
        );
    }
}

/// Whether a restore puts back the revision of a thaw that waits is the answer of the check of its
/// record, and not the number of the revision, which repeats across nodes: an archive of another
/// node at the same revision number, whose record holds no thaw, gives the words of a revision that
/// the restore replaces, and never that the thaw waits for the start. Break: the number comparison
/// kept, and the line says that the thaw waits.
#[cfg(debug_assertions)]
#[test]
fn a_thaw_that_waits_is_judged_by_its_record_and_not_by_a_number() {
    let (_dir, roots, _archive) = orphan_or_waiting(Kind::Waiting, ArchiveAt::WithZone);
    let running = open(&roots)
        .unwrap()
        .generations()
        .current()
        .unwrap()
        .unwrap();
    let (other_dir, other) = adopted();
    let mut made = 1;
    while made < running.value() {
        a_change(&other, &format!("other-{made}"));
        made += 1;
    }
    let archive = other_dir.path().join("other.tar.gz");
    backup(&other, Some(archive.clone()), false, None, "0.1.0").unwrap();
    assert_eq!(revision_of(&archive), running);
    let said = previewed(&roots, &archive);
    let line: Vec<&str> = said
        .lines()
        .filter(|line| line.contains("a thaw of zone home-arpa"))
        .collect();
    assert_eq!(line.len(), 1, "{said}");
    assert!(
        line[0].contains(&format!(
            "waits for the start in revision {running}, which the restore replaces"
        )),
        "{said}"
    );
    assert!(
        !line[0].contains("waits for the start. The restore goes on"),
        "{said}"
    );
}

/// A node that a build before the check stranded: its restore stopped after its files, with its
/// mark, since a thaw of the restored revision waits and no start runs while the mark stands. The
/// words say so, and not "Restart the server": keep the server stopped, and do not delete the mark
/// by hand. A run of the same archive with the check refuses before it writes anything more, with
/// the same advice, and the mark stays. Break: the words of the write path after the files, and the
/// refusal says to restart the server.
#[cfg(debug_assertions)]
#[test]
fn a_node_that_an_older_build_stranded_is_told_to_stay_stopped() {
    let stay = "Keep the server stopped, and do not delete";
    let (_dir, roots, archive) = orphan_or_waiting(Kind::Waiting, ArchiveAt::Last);
    super::super::restore_witness::BEFORE_THE_CHECK.with(|before| before.set(true));
    let error = restore(&roots, &archive, None, true, "0.1.0").unwrap_err();
    assert!(
        error.starts_with("the files are restored and the revision could not be recorded"),
        "{error}"
    );
    assert!(error.contains(stay), "{error}");
    assert!(!error.contains("Restart the server"), "{error}");
    assert!(marked(&roots), "the older build leaves its mark");
    let error = restore(&roots, &archive, None, true, "0.1.0").unwrap_err();
    assert!(error.contains(stay), "{error}");
    assert!(!error.contains("the files are restored"), "{error}");
    assert!(marked(&roots));
}

/// "Start the server first" follows the rules of the append alone, which read the last freeze and
/// not the order of the marks before it. A node takes two updates, then a freeze and a thaw whose
/// append fails; its first transaction is then written again as a thaw with no freeze before it, so
/// the marks of the journal are out of order before the matching last freeze. The dry run and
/// `--yes` say to start the server first and change nothing. One start appends the thaw, and the
/// same archive then meets only the refusal of the marks out of order, with its own way out, and no
/// word of the thaw. The damaged and the foreign journal of the test above are the controls, which
/// say otherwise. Break: hold the order of the marks too, and the dry run sends the operator to
/// another archive.
#[cfg(debug_assertions)]
#[test]
fn a_thaw_after_marks_out_of_order_still_says_to_start_first() {
    let start_first = "Start the server first, so that it appends the thaw, then restore";
    // A node that took two updates before its freeze.
    let (dir, roots) = adopted();
    let file = |name: &str, content: &str| config::Payload::CreateFile {
        path: PathBuf::from(format!("zones/home-arpa/{name}")),
        content: content.into(),
    };
    open(&roots)
        .unwrap()
        .submit(
            config::Command {
                id: config::CommandId::new("home-arpa-add-zone").unwrap(),
                origin: config::ChangeOrigin::Filesystem,
authority: tadoru_core::rights::Authority::Server,
acting: tadoru_core::Acting::server(),
                revision: None,
                payload: config::Payload::Batch(vec![
                    file(
                        "zone.toml",
                        "name = \"home.arpa\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n[[update.allow]]\n\
                         from = [\"192.0.2.1\"]\nnames = [\"*.home.arpa\"]\ntypes = [\"A\"]\n",
                    ),
                    file("records.zone", ZONE),
                ]),
            },
            UnixSeconds::new(150),
        )
        .unwrap();
    super::witness_commands::a_start(&roots);
    {
        let (manager, _live) = started(&roots);
        for (id, label) in [("first", b'a'), ("second", b'b')] {
            manager
                .zones()
                .submit_update(an_update_of(id, label), UnixSeconds::new(300))
                .unwrap();
        }
    }
    freeze_zone(&roots, "home-arpa").unwrap();
    let records = roots.config.path.join("zones/home-arpa/records.zone");
    // The two updates moved the serial to 3, so the edited file goes past it.
    let edited = format!("{}new IN A 192.0.2.9\n", ZONE.replace("( 1 ", "( 4 "));
    std::fs::write(records, edited).unwrap();
    config::fail_next_thaw_append_for_tests();
    let waits = thaw_zone(&roots, "home-arpa", config::ThawSerial::AsWritten).unwrap_err();
    assert!(
        waits.contains("the next start, which writes the thaw"),
        "{waits}"
    );
    let archive = dir.path().join("node.tar.gz");
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();

    // The first transaction written again as a thaw with no freeze before it.
    let journal = roots.state.path.join("zones/home-arpa/updates.jnl");
    let decoded = zone::journal::decode(&std::fs::read(&journal).unwrap()).unwrap();
    let mut written = Vec::new();
    decoded.outline().header.write(&mut written);
    for (_, transaction) in decoded.frames() {
        let transaction = match transaction.sequence {
            1 => zone::journal::Transaction::thaw(
                1,
                transaction.serial_before,
                transaction.serial_before,
                transaction.time,
                transaction.command,
            ),
            _ => transaction.clone(),
        };
        transaction.write(&mut written).unwrap();
    }
    std::fs::write(&journal, &written).unwrap();
    let outline = zone::journal::outline(&written).unwrap();
    assert!(outline.state().is_err(), "the marks are out of order");
    assert!(
        outline
            .frames
            .last()
            .is_some_and(|frame| frame.kind == zone::journal::Kind::Freeze),
        "the journal ends in its freeze"
    );

    let said = previewed(&roots, &archive);
    assert!(said.contains(start_first), "{said}");
    let before = kept(&roots);
    let error = restore(&roots, &archive, None, true, "0.1.0").unwrap_err();
    assert!(error.contains(start_first), "{error}");
    assert!(!marked(&roots));
    assert!(kept(&roots) == before, "the restore changed a file");
    // One start appends the thaw. The marks out of order are a cause of their own, which the check
    // of the frozen journals then names with its way out, and no refusal names the thaw again.
    super::witness_commands::a_start(&roots);
    assert!(
        open(&roots)
            .unwrap()
            .zones()
            .waiting_thaw()
            .unwrap()
            .is_none()
    );
    let error = restore(&roots, &archive, None, true, "0.1.0").unwrap_err();
    assert!(!error.contains("thaws the zone"), "{error}");
    assert!(
        error.contains("are out of order") && error.contains("settle-freeze home-arpa"),
        "{error}"
    );
    assert!(!marked(&roots));
}

/// A frozen journal past the reach of a thaw, of a zone that the running revision does not hold,
/// read with the manager: the refusal names no thaw of the zone, which takes none here, and names a
/// restore of another archive or a primary made at the id first, in the dry run and with `--yes`.
/// Control: the zone that runs here keeps the thaw (the test above). Break: the words of a primary
/// for a zone that is not here.
#[cfg(debug_assertions)]
#[test]
fn a_refusal_for_a_zone_that_is_not_here_names_a_way_out_that_works() {
    let (_dir, roots, archive) = frozen(Kind::Orphan, 1 + (1 << 31) - 1);
    let said = previewed(&roots, &archive);
    assert!(
        said.contains("Zone home-arpa is not a zone of this server, so no thaw takes its journal"),
        "{said}"
    );
    let error = restore(&roots, &archive, None, true, "0.1.0").unwrap_err();
    assert!(
        error.contains(
            "start the server and make zone home-arpa here as a primary zone, which takes its \
             journal back"
        ),
        "{error}"
    );
    assert!(!error.contains("Thaw the zone first"), "{error}");
}

/// A stub zone of `home.arpa` that learns its servers from one primary.
#[cfg(debug_assertions)]
const HOME_STUB: &str = "name = \"home.arpa\"\nkind = \"stub\"\nprimaries = [\"192.0.2.9\"]\n";

/// An archive in `dir` of another node, after one start, whose revision holds `home-arpa` as a
/// stub zone.
#[cfg(debug_assertions)]
fn stub_archive(dir: &Path) -> PathBuf {
    let (_other, roots) = adopted();
    let made = config::Payload::CreateFile {
        path: PathBuf::from("zones/home-arpa/zone.toml"),
        content: HOME_STUB.to_owned(),
    };
    super::restore_unjudged::submitted_as(&roots, "stub", made);
    super::witness_commands::a_start(&roots);
    let archive = dir.join("stub.tar.gz");
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    archive
}

/// A frozen journal here that no thaw takes, the orphan, the damaged journal and the waiting thaw,
/// under a zone that the restored revision holds as a stub zone: the warning says that the stub
/// reads no journal and that the journal stays, never that the start serves the zone frozen or
/// stops it, and the dry run and `--yes` say the same line. The start after the restore then serves
/// the revision and leaves the journal byte for byte. The control is the test of each kind above,
/// whose archive holds the zone as a primary and says that the start reads its journal. Breaks run:
/// read no stub of the restored revision, and each kind says that the start serves or stops the
/// zone; take the words of a primary for a restored stub, and so does that kind.
#[cfg(debug_assertions)]
#[test]
fn a_frozen_journal_under_a_restored_stub_stays() {
    let stub = "holds the zone as a stub zone, which reads no journal";
    for kind in [Kind::Orphan, Kind::Damaged, Kind::Waiting] {
        let (dir, roots, _own) = frozen(kind, 1);
        let archive = stub_archive(dir.path());
        let journal = roots.state.path.join("zones/home-arpa/updates.jnl");
        let said = previewed(&roots, &archive);
        let warned: Vec<&str> = said
            .lines()
            .filter(|line| line.starts_with("warning:") && line.contains("zone home-arpa"))
            .collect();
        assert_eq!(warned.len(), 1, "{kind:?}: {said}");
        let line = warned[0];
        assert!(line.contains(stub), "{kind:?}: {line}");
        assert!(line.contains("The restore goes on"), "{kind:?}: {line}");
        assert!(
            !line.contains("the start after the restore"),
            "{kind:?}: {line}"
        );
        assert!(
            !line.contains("so the start stops the zone"),
            "{kind:?}: {line}"
        );
        let mut report = Vec::new();
        restore_reporting(&roots, &archive, None, true, "0.1.0", &mut report)
            .unwrap_or_else(|error| panic!("{kind:?}: {error}"));
        let ran = String::from_utf8(report).unwrap();
        assert!(ran.lines().any(|ran| ran == line), "{kind:?}: {ran}");
        let bytes = std::fs::read(&journal).unwrap();
        super::witness_commands::a_start(&roots);
        assert_eq!(
            std::fs::read(&journal).unwrap(),
            bytes,
            "{kind:?}: the start changed the journal"
        );
    }
}

/// `tadoru config rollback` with the server stopped makes a zone again over a journal that ends in
/// a freeze, as a command that makes the zone does: the running revision holds no such zone, so no
/// thaw takes it, and the rollback lands. The next start publishes the zone frozen, and the
/// journal stays. Break: the freeze of a zone that the rollback makes refused, which names a thaw
/// of a zone that does not run.
#[cfg(debug_assertions)]
#[test]
fn an_offline_rollback_makes_a_zone_again_over_its_frozen_journal() {
    let (dir, roots) = adopted();
    let file = zone_file(&dir, "home.zone", ZONE);
    import_zone(&roots, "home-arpa", Some("home.arpa"), &file).unwrap();
    super::witness_commands::a_start(&roots);
    freeze_zone(&roots, "home-arpa").unwrap();
    // No command deletes a frozen zone, so the rollback that deletes it skips the checks on a
    // thread of its own.
    std::thread::spawn({
        let roots = roots.clone();
        move || {
            config::uncheck_hand_edits_for_tests();
            crate::cli::config_command::rolled_back_offline(&roots, 1).unwrap();
        }
    })
    .join()
    .unwrap();
    let journal = roots.state.path.join("zones/home-arpa/updates.jnl");
    let bytes = std::fs::read(&journal).unwrap();
    let said = crate::cli::config_command::rolled_back_offline(&roots, 2)
        .unwrap_or_else(|error| panic!("{error}"));
    assert!(said.contains("holds what revision 2 held"), "{said}");
    let (_manager, live) = started(&roots);
    let served = live
        .load()
        .zones
        .iter()
        .find(|zone| zone.id().as_str() == "home-arpa")
        .map(|zone| (zone.frozen(), zone.stopped().map(str::to_owned)));
    assert!(
        matches!(served, Some((Some(_), None))),
        "published frozen: {served:?}"
    );
    assert_eq!(std::fs::read(&journal).unwrap(), bytes);
}

/// A zone frozen here under the mark of a restore that stopped after its files: a run that replaces
/// that restore is refused with the thaw with the server stopped as its first way, that thaw runs
/// under the mark, and the run then goes to its end. Where that restore stopped in its publication,
/// no freeze comes by a command while its marker stands, and a takeover finishes the publication
/// before its check of the journals, so it goes to its end. Break: the
/// words that send a node with a mark to an empty state root first.
#[cfg(debug_assertions)]
#[test]
fn the_thaw_with_the_server_stopped_works_under_a_mark() {
    use crate::cli::restore::{RESTORE_STOPS_AT, restore_taking_over};
    for publication in [false, true] {
        let (dir, roots) = adopted();
        let file = zone_file(&dir, "home.zone", ZONE);
        import_zone(&roots, "home-arpa", Some("home.arpa"), &file).unwrap();
        super::witness_commands::a_start(&roots);
        let a = dir.path().join("a.tar.gz");
        crate::cli::tests::retried(|| backup(&roots, Some(a.clone()), false, None, "0.1.0"))
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(1_100));
        let b = dir.path().join("b.tar.gz");
        crate::cli::tests::retried(|| backup(&roots, Some(b.clone()), false, None, "0.1.0"))
            .unwrap();
        match publication {
            true => state::publish::stop_after_the_marker(),
            false => RESTORE_STOPS_AT.with(|at| at.set(Some("before the publication"))),
        }
        assert!(restore(&roots, &a, None, true, "0.1.0").is_err());
        RESTORE_STOPS_AT.with(|at| at.set(None));
        assert!(marked(&roots), "{publication}");
        if publication {
            // While the marker of a publication stands, no freeze can come by a command, so no
            // held freeze meets the check of a takeover there, which finishes that publication
            // first. The takeover goes to its end.
            assert!(freeze_zone(&roots, "home-arpa").is_err());
            let mut report = Vec::new();
            restore_taking_over(&roots, &b, None, true, &mut report)
                .unwrap_or_else(|error| panic!("{publication}: {error}"));
            assert!(!marked(&roots), "{publication}");
            continue;
        }
        freeze_zone(&roots, "home-arpa").unwrap();
        let mut report = Vec::new();
        let refused = restore_taking_over(&roots, &b, None, true, &mut report).unwrap_err();
        assert!(
            refused.contains(
                "thaw it first with tadoru zone thaw home-arpa, which runs under the mark"
            ),
            "{publication}: {refused}"
        );
        thaw_zone(&roots, "home-arpa", config::ThawSerial::AsWritten)
            .unwrap_or_else(|error| panic!("{publication}: {error}"));
        let mut report = Vec::new();
        restore_taking_over(&roots, &b, None, true, &mut report)
            .unwrap_or_else(|error| panic!("{publication}: {error}"));
        assert!(!marked(&roots), "{publication}");
    }
}

/// A run that replaces the restore of another archive, with an archive whose revision records a
/// thaw that the journal here does not hold: the preview and the run with --yes give the words of
/// a run under a mark, with the flag and no start, and the preview does not ask for the run with
/// --yes. Break: pass the run of a first run to the check of the thaws.
#[cfg(debug_assertions)]
#[test]
fn a_takeover_by_an_archive_of_an_unheld_thaw_names_no_start() {
    use crate::cli::restore::restore_taking_over;
    let (dir, roots, archive) = orphan_or_waiting(Kind::Waiting, ArchiveAt::Last);
    let other = dir.path().join("other.tar.gz");
    std::thread::sleep(std::time::Duration::from_millis(1_100));
    crate::cli::tests::retried(|| backup(&roots, Some(other.clone()), false, None, "0.1.0"))
        .unwrap();
    let pinned = state::backup::PinnedRoot::open(&roots.state.path).unwrap();
    let manifest = state::backup::manifest_of(&other).unwrap();
    state::backup::mark_unfinished(&pinned, &other, &manifest, &[], state::NodeMark::Unknown)
        .unwrap();
    let mut report = Vec::new();
    restore_taking_over(&roots, &archive, None, false, &mut report).unwrap();
    let said = String::from_utf8(report).unwrap();
    assert!(
        said.contains("thaws the zone")
            && said.contains("with --replace-unfinished")
            && !said.contains("Start the server first")
            && !said.contains("Run it again with --yes"),
        "{said}"
    );
    let mut report = Vec::new();
    let refused = restore_taking_over(&roots, &archive, None, true, &mut report).unwrap_err();
    assert!(
        refused.contains("with --replace-unfinished")
            && !refused.contains("Start the server first"),
        "{refused}"
    );
}

/// A restore stopped in its publication over a zone whose thaw waits: the frozen journal stays.
/// A preview of a takeover over that marker names no thaw. The run with --yes finishes that
/// publication first, and only then judges the journal; where it refuses, the thaw with the server
/// stopped works once the file that its own refusal names is copied, since no publication waits any
/// more, and the takeover then goes to its end.
/// Break: a thaw named in the preview over the marker.
#[cfg(debug_assertions)]
#[test]
fn a_takeover_over_a_publication_names_the_thaw_only_after_it_finished_it() {
    use crate::cli::restore::restore_taking_over;
    let (dir, roots, a) = orphan_or_waiting(Kind::Waiting, ArchiveAt::AfterFreeze);
    // B holds the same revision as A, with another fingerprint, so its revision needs no thaw that
    // the journal here lacks.
    let b = dir.path().join("b.tar.gz");
    state::backup::older_archive::rewritten(&a, &b, None, |_, manifest| {
        manifest.created = UnixSeconds::new(manifest.created.value() + 1);
    });
    let journal = roots.state.path.join("zones/home-arpa/updates.jnl");
    state::publish::stop_after_the_marker();
    assert!(restore(&roots, &a, None, true, "0.1.0").is_err());
    let marker = roots.state.path.join(state::publish::MARKER);
    assert!(marked(&roots) && marker.exists() && journal.exists());
    let mut report = Vec::new();
    restore_taking_over(&roots, &b, None, false, &mut report).unwrap();
    let said = String::from_utf8(report).unwrap();
    assert!(!said.contains("tadoru zone thaw"), "{said}");
    assert!(marker.exists());
    let mut report = Vec::new();
    match restore_taking_over(&roots, &b, None, true, &mut report) {
        Ok(()) => assert!(!marked(&roots)),
        Err(refused) => {
            assert!(!marker.exists(), "{refused}");
            // The publication did not write the config root, so the older text there is no edit.
            let left = thaw_zone(&roots, "home-arpa", config::ThawSerial::AsWritten).unwrap_err();
            let named = left
                .split_once("Copy ")
                .and_then(|(_, rest)| rest.split_once(" there"));
            let (named, _) = named.unwrap_or_else(|| panic!("{refused}\n{left}"));
            let records = roots.config.path.join("zones/home-arpa/records.zone");
            std::fs::copy(named, records).unwrap();
            thaw_zone(&roots, "home-arpa", config::ThawSerial::AsWritten)
                .unwrap_or_else(|error| panic!("{refused}\n{error}"));
            let mut report = Vec::new();
            restore_taking_over(&roots, &b, None, true, &mut report)
                .unwrap_or_else(|error| panic!("{refused}\n{error}"));
            assert!(!marked(&roots));
        }
    }
}

/// A whole frozen journal of a zone that the running revision does not hold, past the reach of a
/// thaw, under the mark of another archive: the refusal of a takeover names no thaw, since none
/// takes such a zone, and names another archive or the separate empty state root. Break: the thaw
/// for every whole journal.
#[cfg(debug_assertions)]
#[test]
fn a_frozen_journal_of_no_zone_here_under_a_mark_names_no_thaw() {
    use crate::cli::restore::restore_taking_over;
    let (dir, roots, archive) = frozen(Kind::Orphan, 1 + (1 << 31) - 1);
    let other = dir.path().join("other.tar.gz");
    std::thread::sleep(std::time::Duration::from_millis(1_100));
    crate::cli::tests::retried(|| backup(&roots, Some(other.clone()), false, None, "0.1.0"))
        .unwrap();
    let pinned = state::backup::PinnedRoot::open(&roots.state.path).unwrap();
    let manifest = state::backup::manifest_of(&other).unwrap();
    state::backup::mark_unfinished(&pinned, &other, &manifest, &[], state::NodeMark::Unknown)
        .unwrap();
    for yes in [false, true] {
        let mut report = Vec::new();
        let ran = restore_taking_over(&roots, &archive, None, yes, &mut report);
        let said = match ran {
            Ok(()) => String::from_utf8(report).unwrap(),
            Err(refused) => refused,
        };
        assert!(
            said.contains("zone home-arpa is frozen")
                && !said.contains("tadoru zone thaw home-arpa")
                && (said.contains("--replace-unfinished") || said.contains("--state-dir")),
            "{yes}: {said}"
        );
    }
}

/// A frozen zone whose journal has a damaged end, after a restore over it from an archive of before
/// the freeze and of after it. The report of the restore, the stop of the zone and the refusals of
/// the cut and the remake give the same steps with the ID of the zone. The test does the steps, the
/// statement only where the remake asks for it, and the zone serves with no freeze and takes one
/// again. Break: the steps with no move of the journal, and the remake refuses.
#[cfg(debug_assertions)]
#[test]
fn the_steps_after_a_restore_over_a_damaged_frozen_journal_bring_the_zone_back() {
    use crate::cli::zone_command as zone;
    let id = "home-arpa";
    let stop = |roots: &Roots| {
        let (_manager, live) = started(roots);
        let snapshot = live.snapshot();
        let mut zones = snapshot.zones.iter();
        let zone = zones.find(|zone| zone.id().as_str() == id).unwrap();
        assert!(zone.frozen().is_none());
        zone.stopped().map(String::from)
    };
    let steps = config::journal_aside(&::zone::ZoneId::new(id).unwrap());
    for at in ["remake home-arpa`", "settle-freeze --not-frozen home-arpa`"] {
        assert!(steps.contains(at), "{steps}");
    }
    let mut asked = Vec::new();
    for after_freeze in [false, true] {
        let (_dir, roots, archive) = frozen(Kind::Damaged, 1);
        let journal = roots.state.path.join("zones/home-arpa/updates.jnl");
        if after_freeze {
            std::fs::remove_file(&archive).unwrap();
            let back_up = || backup(&roots, Some(archive.clone()), false, None, "0.1.0");
            crate::cli::tests::retried(back_up).unwrap();
        }
        let mut report = Vec::new();
        restore_reporting(&roots, &archive, None, true, "0.1.0", &mut report).unwrap();
        let said = String::from_utf8(report).unwrap();
        assert!(said.contains(&steps), "{after_freeze}: {said}");
        let stopped = stop(&roots).expect("the damaged journal stops the zone");
        assert!(stopped.contains(&steps), "{after_freeze}: {stopped}");
        let cut = zone::cut_journal(&roots, id, None).unwrap_err();
        assert!(cut.contains(&steps), "{after_freeze}: {cut}");
        let remake = zone::remake_journal(&roots, id).unwrap_err();
        assert!(remake.contains(&steps), "{after_freeze}: {remake}");

        std::fs::rename(&journal, journal.with_extension("jnl.aside")).unwrap();
        let made = zone::remake_journal(&roots, id).unwrap();
        let asks =
            format!("{made:?}").contains("the freeze state of zone home-arpa is not certain");
        if asks {
            crate::cli::witness::settle_freeze(&roots, id, config::Stated::NotFrozen).unwrap();
        }
        asked.push(asks);
        assert_eq!(stop(&roots), None, "{after_freeze}");
        zone::freeze_zone(&roots, id).unwrap();
    }
    assert_eq!(asked, [false, true]);
}
