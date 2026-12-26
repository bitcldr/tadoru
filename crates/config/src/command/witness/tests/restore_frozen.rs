//! The frozen journals of a restore against the rows of its preflight. The preflight here is
//! written by hand, with the rows that a merge leaves, so the tests hold the check alone.

use std::collections::BTreeMap;
use tadoru_core::UnixSeconds;

use dns_proto::Serial;

use super::freeze::seeded_pair;
use super::start::a_start;
use super::thaws::freeze;
use super::*;
use crate::command::witness::{
    FrozenPastRestore, RestoredRow, WitnessHereKind, WitnessPreflight, frozen_past_restore,
};

/// The serial at which [`frozen_node`] freezes `lab.test`.
pub(super) const HEAD: u32 = 3;

/// `lab.test` frozen at [`HEAD`] by its journal, with the server stopped.
pub(super) fn frozen_node() -> tempfile::TempDir {
    let dir = seeded_pair();
    let (manager, live, _) = a_start(&dir, NOW);
    freeze(&manager, "lab-test", NOW + 10);
    drop((manager, live));
    dir
}

/// The journal of `lab.test` in `dir`.
pub(super) fn lab_journal(dir: &tempfile::TempDir) -> std::path::PathBuf {
    state_root(dir)
        .join(crate::ZONES_DIR)
        .join("lab-test")
        .join(zone_store::journal::FILE)
}

/// The running revision of `dir`, as the revision that a restore puts back.
pub(super) fn revision_of(dir: &tempfile::TempDir) -> settings::Unserved {
    let manager = ConfigManager::open(&roots_of(dir)).unwrap();
    let running = manager.generations.current().unwrap().unwrap();
    manager.snapshot_of(running).unwrap()
}

/// A preflight that leaves a witness, with a served row for each apex of `rows` at its serial.
pub(super) fn preflight_of(rows: &[(&str, u32)]) -> WitnessPreflight {
    let rows: BTreeMap<Vec<u8>, RestoredRow> = rows
        .iter()
        .map(|(apex, serial)| {
            (
                wire(apex),
                RestoredRow {
                    content: state::WitnessContent {
                        first: Serial::new(0),
                        serial: Serial::new(*serial),
                        digest: None,
                        digest_version: 1,
                        state: state::WitnessState::Served,
                    },
                    spent_at: None,
                },
            )
        })
        .collect();
    WitnessPreflight {
        signing: None,
        here: WitnessHereKind::Own { lost: false },
        settled: Vec::new(),
        merge: None,
        witnessed: true,
        lost: false,
        lost_cause: None,
        rows,
        past_bound: BTreeMap::new(),
        dry_run: false,
    }
}

/// The serial 2^31 - 1 ahead of [`HEAD`], the nearest that no thaw frame from it passes.
pub(super) const FAR: u32 = HEAD.wrapping_add((1 << 31) - 1);

/// [`frozen_node`] after a thaw of `lab.test` at its serial, so its journal reads whole and thawed.
fn thawed_node() -> tempfile::TempDir {
    let dir = seeded_pair();
    let (manager, live, _) = a_start(&dir, NOW);
    freeze(&manager, "lab-test", NOW + 10);
    super::thaws::thaw(&manager, "lab-test", NOW + 20, false).unwrap();
    drop((manager, live));
    dir
}

/// The check of the journals of `dir` against the revision of `dir` and `preflight`, with the
/// manager of `dir` where `manager`.
pub(super) fn checked(
    dir: &tempfile::TempDir,
    preflight: &WitnessPreflight,
    manager: bool,
) -> Vec<FrozenPastRestore> {
    let restored = revision_of(dir);
    let opened = manager.then(|| ConfigManager::open(&roots_of(dir)).unwrap());
    frozen_past_restore(&state_root(dir), &restored, preflight, opened.as_ref())
}

/// A preflight whose only row of `apex` lies past the bound, at `serial` from the first serial 0.
fn past_bound_of(apex: &str, serial: u32) -> WitnessPreflight {
    let mut preflight = preflight_of(&[]);
    preflight
        .past_bound
        .insert(wire(apex), (Serial::new(0), Serial::new(serial)));
    preflight
}

/// Append a damaged tail to the journal of `lab.test`, after its whole frames.
pub(super) fn damage_tail(dir: &tempfile::TempDir) {
    let mut bytes = std::fs::read(lab_journal(dir)).unwrap();
    bytes.extend_from_slice(&[0xff; 64]);
    std::fs::write(lab_journal(dir), &bytes).unwrap();
}

/// A frozen journal is refused where the row after the restore lies 2^31 - 1 ahead of its head,
/// whole and with a damaged frame after its freeze. The whole one names the thaw. The damaged one,
/// whose zone the start stops for its journal, names the cut, the statement of the freeze, a start
/// and the thaw. The controls: 2^31 - 2 ahead, where a thaw frame passes the row, and a row one
/// behind the head, which any thaw passes. Breaks: hold the row to `thaws_past` alone, which
/// refuses the row behind the head, and one way out for both.
#[test]
fn a_frozen_journal_past_the_reach_of_a_thaw_refuses_the_restore() {
    for damaged in [false, true] {
        let dir = frozen_node();
        if damaged {
            damage_tail(&dir);
        }
        let far = checked(&dir, &preflight_of(&[("lab.test", FAR)]), false);
        let [
            FrozenPastRestore::PastReach {
                zone,
                head,
                serial,
                damaged: cut,
                ..
            },
        ] = far.as_slice()
        else {
            panic!("one refusal, not {far:?}");
        };
        assert_eq!(
            (zone.as_str(), *head, *serial, *cut),
            ("lab-test", Serial::new(HEAD), Serial::new(FAR), damaged)
        );
        let text = far[0].to_string();
        match damaged {
            false => assert!(
                text.contains("tadoru zone thaw lab-test") && !text.contains("journal cut"),
                "{text}"
            ),
            true => assert!(
                text.contains("tadoru zone journal cut lab-test")
                    && text.contains("settle-freeze lab-test --frozen-at 3")
                    && text.contains("tadoru zone thaw lab-test"),
                "{text}"
            ),
        }
        for near in [FAR.wrapping_sub(1), HEAD.wrapping_sub(1), HEAD] {
            assert_eq!(
                checked(&dir, &preflight_of(&[("lab.test", near)]), false),
                Vec::new(),
                "damaged {damaged}, row at {near}"
            );
        }
    }
}

/// A row past the bound holds the journal to its serial as a row does: a frozen journal whose head
/// that serial leaves out of reach refuses, and so does a journal that does not read. The control:
/// a row past the bound at the head of the journal refuses nothing. Break: read the rows alone.
#[test]
fn a_row_past_the_bound_holds_a_frozen_journal_too() {
    let dir = frozen_node();
    let far = checked(&dir, &past_bound_of("lab.test", FAR), false);
    assert!(
        matches!(far.as_slice(), [FrozenPastRestore::PastReach { serial, .. }] if *serial == FAR),
        "{far:?}"
    );
    assert_eq!(
        checked(&dir, &past_bound_of("lab.test", HEAD), false),
        Vec::new()
    );
    std::fs::write(lab_journal(&dir), b"not a journal").unwrap();
    let unread = checked(&dir, &past_bound_of("lab.test", HEAD), false);
    assert!(
        matches!(unread.as_slice(), [FrozenPastRestore::Unread { .. }]),
        "{unread:?}"
    );
}

/// A journal whose freeze frame is damaged reads thawed from its whole frames, and can have lost
/// that freeze, so it refuses the restore as one that does not say. A journal that a cut of a
/// damaged tail made, which recorded that it did not read what it dropped, refuses where the
/// manager opens and reads the ledger. Where no manager opens, a whole thawed journal refuses too,
/// since nothing reads the ledger: that fails safe. Each way out names the statement before the
/// restore. The control: a whole thawed journal passes with the manager. Breaks: take a damaged
/// thawed reading as thawed, read no ledger, and pass a thawed journal where no manager opens.
#[test]
fn a_thawed_reading_that_can_hide_a_freeze_refuses_the_restore() {
    let row = [("lab.test", HEAD)];
    let dir = frozen_node();
    let mut bytes = std::fs::read(lab_journal(&dir)).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xff;
    std::fs::write(lab_journal(&dir), &bytes).unwrap();
    let damaged = checked(&dir, &preflight_of(&row), false);
    let [FrozenPastRestore::Unread { why, .. }] = damaged.as_slice() else {
        panic!("one refusal, not {damaged:?}");
    };
    assert!(why.contains("can be a freeze"), "{why}");
    assert!(damaged[0].to_string().contains("settle-freeze lab-test"));

    let dir = thawed_node();
    assert_eq!(checked(&dir, &preflight_of(&row), true), Vec::new());
    let blind = checked(&dir, &preflight_of(&row), false);
    let [FrozenPastRestore::Unread { why, .. }] = blind.as_slice() else {
        panic!("one refusal, not {blind:?}");
    };
    assert!(why.contains("does not open"), "{why}");
    damage_tail(&dir);
    let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
    let id = crate::command::tests::id("cut-lab");
    let origin = crate::command::tests::by_hand();
    let command = state::JournalCommand {
        id: &id,
        origin: &origin,
        by: &tadoru_core::Acting::server(),
        summary: "zone journal cut lab-test",
        now: UnixSeconds::new(NOW + 60),
    };
    let crate::command::CutDecision::Cut(cut) = manager
        .stopped()
        .decide_cut(&zone::ZoneId::new("lab-test").unwrap(), None)
        .unwrap()
    else {
        panic!("a cut");
    };
    manager.stopped().make_cut(cut, &command).unwrap();
    drop(manager);
    assert_eq!(checked(&dir, &preflight_of(&row), false).len(), 1);
    let cut = checked(&dir, &preflight_of(&row), true);
    let [FrozenPastRestore::Unread { why, .. }] = cut.as_slice() else {
        panic!("one refusal, not {cut:?}");
    };
    assert!(
        why.contains("did not") || why.contains("does not show"),
        "{why}"
    );
}

/// The apex is the one that the revision of the restore names for the zone id of the journal, not
/// the one that the zone served before. The revision of an archive names `other.test` for
/// `lab-test`: a far row of `lab.test` refuses nothing, and a far row of `other.test` refuses. The
/// control is the first test, where the revision names `lab.test`.
#[test]
fn a_frozen_journal_is_held_to_the_apex_of_the_restored_zone() {
    let dir = frozen_node();
    let (archive, manager, _live) = serving();
    let files = |name: &str, content: &str| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/lab-test/{name}")),
        content: content.into(),
    };
    generation(
        &manager,
        "other",
        Payload::Batch(vec![
            files("zone.toml", "name = \"other.test\"\nkind = \"primary\"\n"),
            files(
                "records.zone",
                "$TTL 300\n@ IN SOA ns.other.test. admin.other.test. (3 3600 600 604800 300)\n\
                 @ IN NS ns.other.test.\nns IN A 192.0.2.7\n",
            ),
        ]),
        NOW,
    );
    drop(manager);
    let restored = revision_of(&archive);
    let check = |rows: &[(&str, u32)]| {
        frozen_past_restore(&state_root(&dir), &restored, &preflight_of(rows), None)
    };
    assert_eq!(
        check(&[("lab.test", FAR), ("other.test", HEAD)]),
        Vec::new()
    );
    let far = check(&[("lab.test", HEAD), ("other.test", FAR)]);
    assert!(
        matches!(far.as_slice(), [FrozenPastRestore::PastReach { apex, .. }] if apex.starts_with("other.test")),
        "{far:?}"
    );
}

/// A journal of a zone id that the revision of the restore does not hold is not checked: the
/// revision of an archive that holds `example-test` alone leaves the frozen journal of `lab-test`
/// alone, whatever its row. A later revision that makes the zone over it judges it. The
/// control is the first test.
#[test]
fn a_journal_of_a_zone_that_the_restore_does_not_hold_is_not_checked() {
    let dir = frozen_node();
    let (archive, manager, _live) = serving();
    drop(manager);
    assert_eq!(
        frozen_past_restore(
            &state_root(&dir),
            &revision_of(&archive),
            &preflight_of(&[("lab.test", FAR)]),
            None,
        ),
        Vec::new()
    );
}

/// A journal whose header does not read refuses the restore and names the file, since nothing
/// says whether its zone is frozen. The controls: a zone with no journal, and the same damaged
/// journal where no row stands for its apex, and where no witness stands after the restore.
#[test]
fn a_journal_that_does_not_say_whether_it_is_frozen_refuses_the_restore() {
    let dir = frozen_node();
    std::fs::write(lab_journal(&dir), b"not a journal").unwrap();
    let refused = checked(&dir, &preflight_of(&[("lab.test", HEAD)]), false);
    let [FrozenPastRestore::Unread { zone, why, .. }] = refused.as_slice() else {
        panic!("one refusal, not {refused:?}");
    };
    assert_eq!(zone.as_str(), "lab-test");
    assert!(why.contains("updates.jnl"), "{why}");
    assert_eq!(
        checked(&dir, &preflight_of(&[("example.test", HEAD)]), true),
        Vec::new()
    );
    let mut none = preflight_of(&[("lab.test", HEAD)]);
    none.witnessed = false;
    assert_eq!(checked(&dir, &none, false), Vec::new());
    std::fs::remove_file(lab_journal(&dir)).unwrap();
    assert_eq!(
        checked(&dir, &preflight_of(&[("lab.test", FAR)]), false),
        Vec::new()
    );
}
