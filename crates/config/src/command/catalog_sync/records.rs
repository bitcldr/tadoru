//! The id of the command of a sync and the catalog record through a started server: the try and
//! its parts, the record that each revision carries, the hold of `changed-elsewhere`, and the
//! bound of the record. Each test holds the same sync before the event as its control, and names
//! its planted break.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use tadoru_core::Revision;
use tadoru_core::UnixSeconds;

use dns_proto::Serial;
use tadoru_core::{ChangeOrigin, CommandState};
use zone::ZoneId;
use zone::catalog::{CatalogPlan, Held, HoldReason, PlanDigest, Planned, Reason};

use super::fixture::{
    CATALOG, CATALOG_META, Listed, Server, WEEK, catalog_id, copy_of, member, name,
};
use super::tests::{
    ONE, TWO, adds, applied, ended, id_of, list, meta_path, other_copy, other_id, other_synced,
    ready, refusal, rows,
};
use super::{PlanRead, SyncEnded, Synced};
use crate::command::ids::{SyncParts, catalog_sync_id};
use crate::command::{CRASH_BEFORE, CommandError, CrashBefore, Payload, RecordTag};
use crate::generation::{CatalogMembers, Catalogs, ConfigGeneration, SyncRecord};

/// The member `three.partner.example` at the label `m3`.
const THREE: Listed<'static> = ("m3", "three.partner.example", &[]);

/// The member `four.partner.example` at the label `m4`.
const FOUR: Listed<'static> = ("m4", "four.partner.example", &[]);

/// The record of the revision in force.
pub(super) fn record(server: &Server) -> ConfigGeneration {
    server
        .manager()
        .recorded_generation(Revision::new(server.revision()))
        .unwrap()
        .unwrap()
}

/// The digest that the record in force keeps for the last sync of catalog `id`.
pub(super) fn entry(server: &Server, id: &ZoneId) -> Option<[u8; 32]> {
    record(server).catalogs.last_sync(id.as_str())
}

/// The plan of a read that waits, with its hold.
fn held(read: PlanRead) -> (Planned, Held) {
    match read {
        PlanRead::Planned { plan, .. } => match *plan {
            CatalogPlan::Held(planned, held) => (planned, held),
            other => panic!("no plan that waits: {other:?}"),
        },
        other => panic!("no plan that waits: {other:?}"),
    }
}

/// The reason of the hold of a read that waits.
fn waits(read: PlanRead) -> HoldReason {
    held(read).1.reason()
}

/// The plan of the other catalog `catalog-x` now.
fn plan_of_x(server: &Server) -> PlanRead {
    let now = server.now();
    server
        .manager()
        .zones()
        .catalog_plan(&other_id(), 0, UnixSeconds::new(now))
        .unwrap()
}

/// The parts of the id of try `attempt` of a sync of `catalog` now, for the plan `plan`, which
/// releases `release`.
fn parts_now<'a>(
    server: &Server,
    catalog: &'a ZoneId,
    plan: PlanDigest,
    release: Option<PlanDigest>,
    attempt: u32,
) -> SyncParts<'a> {
    let held = server.manager().zones().held_copy(catalog).unwrap();
    let revision = server.revision();
    let identity = server
        .manager()
        .record_identity(Revision::new(revision))
        .unwrap()
        .unwrap();
    SyncParts {
        catalog,
        serial: held.copy().zone().soa().serial,
        copy: held.digest().octets(),
        base: Some(RecordTag::of(Revision::new(revision), &identity)),
        plan: *plan.as_bytes(),
        release: release.map(|release| *release.as_bytes()),
        attempt,
    }
}

/// The copy of the other catalog `x.test` at `serial` that lists `members`.
fn x_copy(serial: u32, members: &[Listed<'_>]) -> zone::copy::Copy {
    let mut text = format!(
        "$TTL 0\n@ IN SOA invalid. invalid. {serial} 3600 600 {WEEK} 0\n@ IN NS invalid.\n\
         version IN TXT \"2\"\n"
    );
    for (label, zone, _) in members {
        text.push_str(&format!("{label}.zones IN PTR {zone}.\n"));
    }
    copy_of(other_id(), name("x.test"), &text)
}

/// Run `step` with a crash at `at`, and start the server again.
fn crashed(server: &mut Server, at: CrashBefore, step: impl FnOnce(&Server)) {
    CRASH_BEFORE.with(|crash| crash.set(Some(at)));
    let crash = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| step(server)));
    CRASH_BEFORE.with(|crash| crash.set(None));
    assert!(crash.is_err(), "{at:?}: the crash came");
    server.restart();
}

/// A server whose catalog synced four members, and whose copy at serial 2 lists [`ONE`] alone, so
/// the plan removes three of four and waits for its removals. With the revision before the plan
/// and the digest of the plan.
fn four_then_one() -> (Server, u64, PlanDigest) {
    let server = Server::new("");
    list(&server, 1, &[ONE, TWO, THREE, FOUR]);
    server.synced();
    let before = server.revision();
    list(&server, 2, &[ONE]);
    let (planned, hold) = held(server.plan());
    assert_eq!(hold.reason(), HoldReason::Removals);
    assert_eq!(planned.remove().len(), 3);
    (server, before, *hold.digest())
}

/// Test 1. A release of plan P applies. A rollback to the revision before it puts the four members
/// back, so P waits again, now with `changed-elsewhere`, and a try with no release writes no row. A
/// release of the same digest at the same serial and the same try applies again as a new revision,
/// because the revision in force is another base. Break: the id leaves out the `RecordTag`, so the
/// second release gets the answer of the first and runs nothing.
#[test]
fn a_release_after_a_rollback_runs_again_at_the_same_serial() {
    let (server, before, plan) = four_then_one();
    let (released, planned) = applied(server.sync_try(Some(plan), 1));
    assert_eq!(planned.remove().len(), 3);
    assert!(server.meta(&id_of(TWO)).is_none());

    let back = server
        .revise(Payload::Rollback {
            to: Revision::new(before),
        })
        .unwrap();
    assert!(
        server.meta(&id_of(TWO)).is_some(),
        "the rollback put it back"
    );
    let (_, again) = held(server.plan());
    assert_eq!(again.reason(), HoldReason::ChangedElsewhere);
    assert_eq!(*again.digest(), plan, "the same plan");
    let count = rows(&server);
    assert!(matches!(
        ended(server.sync_try(None, 1)),
        SyncEnded::Held(..)
    ));
    assert_eq!(rows(&server), count, "a plan that waits writes no row");

    let (revision, planned) = applied(server.sync_try(Some(plan), 1));
    assert!(
        revision > back.value(),
        "revision {revision} after the rollback {back}"
    );
    assert_ne!(revision, released);
    assert_eq!(planned.remove().len(), 3);
    assert!(server.meta(&id_of(TWO)).is_none());
    assert_eq!(rows(&server), count + 1);
}

/// Test 2. A sync that the preflight refuses leaves a `failed` row. Once the fault is mended, the
/// same try is spent and answers `AlreadyFailed`, and the next try syncs with a new id. The
/// control: the sync before the refusal applies. Break: the id leaves out the try.
#[test]
fn a_refused_try_is_spent_and_the_next_try_syncs() {
    let server = Server::new("");
    list(&server, 1, &[ONE]);
    server.synced();
    list(&server, 2, &[ONE, TWO]);
    server.refuse.store(true, Ordering::SeqCst);
    let refused = server.sync_try(None, 1);
    server.refuse.store(false, Ordering::SeqCst);
    assert!(refused.is_err(), "{refused:?}");
    let failed = server
        .manager()
        .control
        .revisions(None, 1)
        .unwrap()
        .remove(0);
    assert_eq!(failed.state, CommandState::Failed);

    let again = server.sync_try(None, 1);
    assert!(
        matches!(&again, Err(CommandError::AlreadyFailed { id, .. }) if *id == failed.id),
        "{again:?}"
    );
    let synced = server.sync_try(None, 2).unwrap();
    let Synced::Applied { applied, planned } = synced else {
        panic!("the next try did not apply: {synced:?}");
    };
    assert_ne!(applied.id, failed.id);
    assert_eq!(adds(&planned), [id_of(TWO)]);
}

/// Test 3. A release of a plan that waits for its removals syncs at the same serial and on the same
/// base, at the same try. Its id is the id of its parts with the release, and the same parts with
/// no release give another id. Break: the id leaves out the release.
#[test]
fn a_release_is_another_command_than_the_plan_that_waited() {
    let (server, _, plan) = four_then_one();
    let base = server.revision();
    let count = rows(&server);
    assert!(matches!(
        ended(server.sync_try(None, 1)),
        SyncEnded::Held(..)
    ));
    assert_eq!(rows(&server), count);
    let catalog = catalog_id();
    let waited = parts_now(&server, &catalog, plan, None, 1);
    let releases = parts_now(&server, &catalog, plan, Some(plan), 1);

    let synced = server.sync_try(Some(plan), 1).unwrap();
    let Synced::Applied { applied, .. } = synced else {
        panic!("the release did not apply: {synced:?}");
    };
    assert_eq!(applied.revision, base + 1, "on the same base");
    assert_eq!(applied.id, catalog_sync_id(&releases));
    assert_ne!(applied.id, catalog_sync_id(&waited));
    let sync = record(&server).catalogs.sync.unwrap();
    assert_eq!(sync.serial, Serial::new(2), "at the same serial");
}

/// The `zone.toml` and the `records.zone` of a primary zone of the operator at the apex of
/// [`TWO`].
fn primary_of_two(made: bool) -> Payload {
    let dir = PathBuf::from("zones/two-primary");
    Payload::Batch(match made {
        true => vec![
            Payload::CreateFile {
                path: dir.join("zone.toml"),
                content: "name = \"two.partner.example\"\nkind = \"primary\"\n".into(),
            },
            Payload::CreateFile {
                path: dir.join("records.zone"),
                content: "$TTL 300\n\
                          @ IN SOA ns.two.partner.example. admin.two.partner.example. \
                          ( 1 3600 600 604800 300 )\n\
                          @ IN NS ns.two.partner.example.\n\
                          ns IN A 192.0.2.1\n"
                    .into(),
            },
        ],
        false => vec![
            Payload::DeleteFile {
                path: dir.join("zone.toml"),
            },
            Payload::DeleteFile {
                path: dir.join("records.zone"),
            },
        ],
    })
}

/// Test 4. A clash with a primary zone of the operator: the first sync refuses the member and makes
/// the rest. A revision of the operator deletes the primary, and a sync at the same serial makes
/// the member. The control: the first sync, before the revision.
#[test]
fn a_clash_that_a_revision_ends_makes_the_member_at_the_same_serial() {
    let server = Server::new("");
    server.revise(primary_of_two(true)).unwrap();
    list(&server, 1, &[ONE, TWO]);
    let (_, planned) = applied(server.sync_try(None, 1));
    assert_eq!(adds(&planned), [id_of(ONE)]);
    assert!(
        matches!(refusal(&planned, TWO.1), Some(Reason::Clash { .. })),
        "{planned:?}"
    );

    server.revise(primary_of_two(false)).unwrap();
    let (_, planned) = applied(server.sync_try(None, 1));
    assert_eq!(adds(&planned), [id_of(TWO)]);
    assert!(server.meta(&id_of(TWO)).is_some());
    let sync = record(&server).catalogs.sync.unwrap();
    assert_eq!(sync.serial, Serial::new(1), "at the same serial");
}

/// Test 5. A crash after the row and before the mark: the start writes the row off, and the same
/// try at a later moment gets the first answer and writes nothing. The next try writes one
/// revision. A crash after the flip: the start activates the row, and the same try at a later
/// moment finds an empty plan, so there is one revision. The control: the sync before the crash
/// applies. Break: the id takes the moment too, so the same try runs again.
#[test]
fn a_retry_of_the_same_try_after_a_crash_writes_one_revision() {
    let set_up = || {
        let server = Server::new("");
        list(&server, 1, &[ONE]);
        server.synced();
        list(&server, 2, &[ONE, TWO]);
        let before = server.revision();
        (server, before)
    };

    let (mut server, before) = set_up();
    crashed(&mut server, CrashBefore::Mark, |server| {
        let _ = server.sync_try(None, 1);
    });
    assert_eq!(server.revision(), before);
    let count = rows(&server);
    let later = server.now() + 3_600;
    let again = server.sync_try_at(None, 1, 0, later);
    assert!(
        matches!(again, Err(CommandError::AlreadyFailed { .. })),
        "{again:?}"
    );
    assert_eq!((server.revision(), rows(&server)), (before, count));
    let synced = server.sync_try_at(None, 2, 0, later + 10).unwrap();
    assert!(matches!(synced, Synced::Applied { .. }), "{synced:?}");
    assert_ne!(server.revision(), before);
    assert_eq!(rows(&server), count + 1, "one revision");

    let (mut server, before) = set_up();
    crashed(&mut server, CrashBefore::UnmovedWarning, |server| {
        let _ = server.sync_try(None, 1);
    });
    assert_eq!(server.revision(), before + 1, "the start activated it");
    let count = rows(&server);
    let later = server.now() + 3_600;
    assert!(matches!(
        ended(server.sync_try_at(None, 1, 0, later)),
        SyncEnded::Empty(_)
    ));
    assert_eq!((server.revision(), rows(&server)), (before + 1, count));
}

/// A server whose catalog synced [`ONE`] and [`TWO`], then [`ONE`] alone, with the `zone.toml`
/// that the first sync wrote for [`TWO`].
fn one_after_two() -> (Server, String) {
    let server = Server::new("");
    list(&server, 1, &[ONE, TWO]);
    server.synced();
    let two = server.meta(&id_of(TWO)).unwrap();
    list(&server, 2, &[ONE]);
    server.synced();
    (server, two)
}

/// Test 6. Three hand changes after a sync each make the next plan wait with `changed-elsewhere`:
/// a hand deletion of a member, a hand edit of `member_label`, and a hand restore, a revision that
/// puts back the file of a member that the sync removed. The control: the same next listing with
/// no hand change syncs. Break: `last_sync` is `None`, as in 11a.
#[test]
fn a_hand_change_after_a_sync_makes_the_next_plan_wait() {
    let next = |server: &Server| {
        list(server, 3, &[ONE, THREE]);
        server.plan()
    };
    let (server, _) = one_after_two();
    assert_eq!(adds(&ready(next(&server))), [id_of(THREE)]);
    applied(server.sync_try(None, 1));

    let (server, _) = one_after_two();
    server
        .revise(Payload::DeleteFile {
            path: meta_path(&id_of(ONE)),
        })
        .unwrap();
    assert_eq!(waits(next(&server)), HoldReason::ChangedElsewhere);

    let (server, _) = one_after_two();
    let relabeled = server
        .meta(&id_of(ONE))
        .unwrap()
        .replace("member_label = \"m1\"", "member_label = \"m9\"");
    server
        .revise(Payload::ReplaceFile {
            path: meta_path(&id_of(ONE)),
            content: relabeled,
        })
        .unwrap();
    assert_eq!(waits(next(&server)), HoldReason::ChangedElsewhere);

    let (server, two) = one_after_two();
    server
        .revise(Payload::CreateFile {
            path: meta_path(&id_of(TWO)),
            content: two,
        })
        .unwrap();
    assert_eq!(waits(next(&server)), HoldReason::ChangedElsewhere);
}

/// Test 7. The row of a sync has the origin `catalog` with the catalog as its actor. Its record
/// holds the serial, the new names and the `after` of the plan. The next revision carries the
/// entry and names no sync. Break: the record holds no `sync`.
#[test]
fn the_row_and_the_record_of_a_sync_name_it() {
    let server = Server::new("");
    list(&server, 1, &[ONE, TWO]);
    let synced = server.sync_try(None, 1).unwrap();
    let Synced::Applied { applied, planned } = synced else {
        panic!("the sync did not apply: {synced:?}");
    };
    let row = server.manager().control.get(&applied.id).unwrap().unwrap();
    assert_eq!(
        row.origin,
        ChangeOrigin::Catalog {
            zone: CATALOG.into()
        }
    );
    assert_eq!(row.origin.actor(), Some(CATALOG));
    assert!(
        applied.id.as_str().starts_with("catalog:"),
        "{}",
        applied.id
    );
    assert_eq!(planned.new_names(), 2);
    let catalogs = record(&server).catalogs;
    assert_eq!(
        catalogs.sync,
        Some(SyncRecord {
            zone: CATALOG.into(),
            serial: Serial::new(1),
            new_names: 2,
        })
    );
    let after: Vec<CatalogMembers> = planned
        .after()
        .iter()
        .map(|(id, digest)| CatalogMembers {
            zone: id.as_str().to_string(),
            digest: *digest.as_bytes(),
        })
        .collect();
    assert_eq!(catalogs.members, after);

    server
        .revise(Payload::CreateFile {
            path: PathBuf::from("notes/next.md"),
            content: "next\n".into(),
        })
        .unwrap();
    let carried = record(&server).catalogs;
    assert_eq!(carried.members, after, "carried");
    assert!(carried.sync.is_none(), "a sync is never carried");
}

/// The `zone.toml` of a member of `catalog-x` that the operator made by hand.
fn hand_member_of_x(server: &Server) -> Payload {
    let five = member("five.partner.example", "m5");
    let text = server
        .meta(&id_of(ONE))
        .unwrap()
        .replace("one.partner.example", "five.partner.example")
        .replace("member_label = \"m1\"", "member_label = \"m5\"");
    Payload::CreateFile {
        path: meta_path(&five),
        content: text,
    }
}

/// Test 8. A `coo` moves [`ONE`] from `catalog-x` to this catalog. The record gives `catalog-x` the
/// `after` of the move, so the next plan of `catalog-x` applies. The control: a member that the
/// operator adds to `catalog-x` by hand before the move keeps the old entry of `catalog-x`, which
/// then waits. Break: `Other` takes no `last_sync`.
#[test]
fn a_coo_move_records_the_after_of_the_other_catalog() {
    let moved = |hand: bool| {
        let server = Server::new("");
        other_synced(&server);
        let x_before = entry(&server, &other_id()).unwrap();
        if hand {
            server.revise(hand_member_of_x(&server)).unwrap();
        }
        list(&server, 1, &[ONE]);
        server.load(&other_id(), other_copy(6, true)).unwrap();
        let (_, planned) = applied(server.sync_try(None, 1));
        assert_eq!(planned.change().len(), 1, "{planned:?}");
        server.load(&other_id(), x_copy(7, &[THREE])).unwrap();
        (server, x_before)
    };

    let (server, x_before) = moved(false);
    let x_after = entry(&server, &other_id()).unwrap();
    assert_ne!(x_after, x_before, "the move wrote the after of catalog-x");
    let planned = ready(plan_of_x(&server));
    assert_eq!(adds(&planned), [id_of(THREE)]);

    let (server, x_before) = moved(true);
    assert_eq!(entry(&server, &other_id()), Some(x_before), "no after");
    assert_eq!(waits(plan_of_x(&server)), HoldReason::ChangedElsewhere);
}

/// Strip the catalog record from the record in force, as an older build wrote it.
#[cfg(debug_assertions)]
fn strip_catalogs(server: &Server) {
    let revision = server.revision();
    let mut stripped = record(server);
    stripped.catalogs = Catalogs::default();
    let row = (
        stripped.to_bytes().unwrap(),
        i64::try_from(revision).unwrap(),
    );
    server
        .manager()
        .control
        .lock_for_tests()
        .execute(
            "UPDATE commands SET generation = ?1 WHERE revision = ?2",
            row,
        )
        .unwrap();
    assert!(record(server).catalogs.is_empty());
}

/// Test 9. A record with no catalogs, as from an older build. Each catalog with members waits with
/// `changed-elsewhere`, and a `coo` from such a catalog gives it no `after`. A new catalog with no
/// members syncs. The control: the same next plans before the record lost its catalogs. Break: an
/// absent entry passes, as `None`.
#[cfg(debug_assertions)]
#[test]
fn a_record_with_no_catalogs_makes_a_catalog_with_members_wait() {
    let set_up = || {
        let server = Server::new("");
        other_synced(&server);
        list(&server, 1, &[TWO]);
        server.synced();
        server
    };
    let server = set_up();
    server.load(&other_id(), x_copy(7, &[ONE, FOUR])).unwrap();
    assert_eq!(adds(&ready(plan_of_x(&server))), [id_of(FOUR)]);
    list(&server, 2, &[TWO, THREE]);
    assert_eq!(adds(&ready(server.plan())), [id_of(THREE)]);

    let server = set_up();
    strip_catalogs(&server);
    server.load(&other_id(), x_copy(7, &[ONE, FOUR])).unwrap();
    assert_eq!(waits(plan_of_x(&server)), HoldReason::ChangedElsewhere);
    list(&server, 2, &[TWO, THREE]);
    assert_eq!(waits(server.plan()), HoldReason::ChangedElsewhere);
    // A move of ONE from catalog-x gives catalog-x no after, whose members are not those of a sync
    // that the record names.
    list(&server, 3, &[TWO, ONE]);
    server.load(&other_id(), other_copy(8, true)).unwrap();
    let (planned, _) = held(server.plan());
    let after: Vec<&ZoneId> = planned.after().iter().map(|(id, _)| id).collect();
    assert_eq!(after, [&catalog_id()]);

    // A new catalog with no members syncs.
    let y = ZoneId::new("catalog-y").unwrap();
    server
        .revise(Payload::CreateFile {
            path: meta_path(&y),
            content: CATALOG_META
                .replace("catalog.test", "y.test")
                .replace(", \"example.com\"", ""),
        })
        .unwrap();
    let text = format!(
        "$TTL 0\n@ IN SOA invalid. invalid. 1 3600 600 {WEEK} 0\n@ IN NS invalid.\n\
         version IN TXT \"2\"\nm6.zones IN PTR six.partner.example.\n"
    );
    server
        .load(&y, copy_of(y.clone(), name("y.test"), &text))
        .unwrap();
    let sync = super::SyncTry {
        catalog: y.clone(),
        release: None,
        attempt: 1,
    };
    let now = server.now();
    let (_, planned) = applied(server.manager().zones().submit_catalog_sync(
        sync,
        0,
        UnixSeconds::new(now),
    ));
    assert_eq!(planned.add().len(), 1);
}

/// Test 10. A revision deletes the catalog with its members, and a later one makes it again at the
/// same id: its first sync applies. The control: the sync before the deletion. Break: every entry
/// is carried, the deleted catalogs too.
#[test]
fn a_catalog_made_again_at_its_id_starts_with_no_entry() {
    let server = Server::new("");
    list(&server, 1, &[ONE]);
    server.synced();
    assert!(entry(&server, &catalog_id()).is_some());
    server
        .revise(Payload::Batch(vec![
            Payload::DeleteFile {
                path: meta_path(&catalog_id()),
            },
            Payload::DeleteFile {
                path: meta_path(&id_of(ONE)),
            },
        ]))
        .unwrap();
    assert!(entry(&server, &catalog_id()).is_none());

    server
        .revise(Payload::CreateFile {
            path: meta_path(&catalog_id()),
            content: CATALOG_META.into(),
        })
        .unwrap();
    list(&server, 5, &[ONE]);
    let (_, planned) = applied(server.sync_try(None, 1));
    assert_eq!(adds(&planned), [id_of(ONE)]);
}

/// The name of a file of four parts, each of 245 control characters and a five-digit number. TOML
/// writes six bytes for each control character.
fn escaped_path(at: usize) -> PathBuf {
    let part = |n: usize| {
        let mut text: String = std::iter::repeat_n('\u{1}', 245).collect();
        text.push_str(&format!("{n:05}"));
        text
    };
    [part(0), part(1), part(2), part(at)].iter().collect()
}

/// How many files of padding a set holds.
const PADS: usize = 13;

/// [`PADS`] paths of `length` letters in all, each at least one, under `notes/`, in parts of at
/// most 200 letters. A path holds at most 600 letters, as four directories at most.
fn padding(length: usize) -> Vec<PathBuf> {
    assert!((PADS..=PADS * 600).contains(&length), "{length}");
    (0..PADS)
        .map(|at| {
            let mut left = length / PADS + usize::from(at < length % PADS);
            let mut path = PathBuf::from("notes").join(format!("q{at:02}"));
            while left > 0 {
                let part = left.min(200);
                path.push("p".repeat(part));
                left -= part;
            }
            path
        })
        .collect()
}

/// The words of a refusal that is `Invalid`.
fn invalid(error: CommandError) -> String {
    match error {
        CommandError::Invalid(error) => error.to_string(),
        other => panic!("not invalid: {other:?}"),
    }
}

/// Test 11. A set whose record fits without the catalog record and not with it. The dry run and the
/// save refuse with the same words, the pointer does not move, and no directory of the revision
/// stays. The control: a set shorter by the size of the catalog record saves. Break:
/// `record_bound` leaves out the catalog bytes, so the dry run passes.
#[test]
fn the_catalog_record_counts_in_the_bound_of_the_record() {
    use crate::generation::{Marks, manifest_of, record_bound};

    let server = Server::new("");
    list(&server, 1, &[ONE]);
    server.synced();
    let manager = server.manager();
    let current = server.revision();
    let carried = record(&server).catalogs;
    assert_eq!(carried.members.len(), 1);
    let next = manager.control.next_revision().unwrap().value();
    let running = manager.files_of(Revision::new(current)).unwrap();
    let bound = |files: &crate::generation::FileSet, catalogs: &Catalogs| {
        let marks = Marks {
            catalogs: catalogs.clone(),
            ..Marks::default()
        };
        record_bound(
            Revision::new(next),
            Some(Revision::new(current)),
            manifest_of(files),
            &[],
            &marks,
        )
        .unwrap()
    };
    let none = Catalogs::default();
    let size = bound(&running, &carried) - bound(&running, &none);
    assert!((150..=300).contains(&size), "{size}");

    // The escaped files take the set near the bound, and the padding to the byte.
    let escaped = |count: usize| {
        let mut files = running.clone();
        for at in 0..count {
            let file = (b"x\n".to_vec(), crate::generation::Scope::Shared);
            files.insert(escaped_path(at), file);
        }
        files
    };
    let target = state::MAX_GENERATION_BYTES - size / 2;
    let set_of = |count: usize, pad: usize| {
        let mut files = escaped(count);
        for path in padding(pad) {
            files.insert(path, (b"x\n".to_vec(), crate::generation::Scope::Shared));
        }
        let edits: Vec<Payload> = (0..count)
            .map(escaped_path)
            .chain(padding(pad))
            .map(|path| Payload::CreateFile {
                path,
                content: "x\n".into(),
            })
            .collect();
        (Payload::Batch(edits), files)
    };
    let least = bound(&set_of(0, PADS).1, &none);
    let each = bound(&set_of(1, PADS).1, &none) - least;
    let count = (target - least) / each;
    let set = |pad: usize| set_of(count, pad);
    let mut pad = PADS;
    for _ in 0..8 {
        let without = bound(&set(pad).1, &none);
        pad = (pad + target).checked_sub(without).unwrap();
    }
    let (payload, files) = set(pad);
    // The padding meets the target within the slashes of its parts, far inside half the size.
    let without = bound(&files, &none);
    assert!(
        without.abs_diff(target) < size / 4,
        "{without} for {target}"
    );
    assert!(
        without <= state::MAX_GENERATION_BYTES,
        "it fits without the catalog record"
    );
    assert!(bound(&files, &carried) > state::MAX_GENERATION_BYTES);

    let words = "would need a record of up to";
    let count = rows(&server);
    let command = crate::command::tests::command("long", payload.clone());
    let checked = invalid(
        manager
            .check(&command, false, UnixSeconds::new(server.now()))
            .outcome
            .unwrap_err(),
    );
    assert!(checked.contains(words), "{checked}");
    let saved = invalid(server.revise(payload).unwrap_err());
    assert_eq!(saved, checked, "the same words");
    assert_eq!(server.revision(), current);
    assert_eq!(rows(&server), count + 1, "the failed row");
    let generations = manager.roots.state.path.join(crate::generation::DIRECTORY);
    let listed: Vec<String> = std::fs::read_dir(&generations)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        listed
            .iter()
            .all(|name| !name.starts_with(".staging.") && *name != next.to_string()),
        "{listed:?}"
    );

    let (payload, files) = set(pad - size);
    assert!(bound(&files, &carried) <= state::MAX_GENERATION_BYTES);
    server.revise(payload).unwrap();
    assert_eq!(server.revision(), next + 1);
}

/// Test 12. An adoption over the running generation, as a restore submits it, records no entry.
/// The next listing changes the members, and its plan waits with `changed-elsewhere`. The control:
/// the same listing with no adoption applies. Break: the adoption carries the record.
#[test]
fn a_restore_over_a_running_server_makes_each_catalog_with_members_wait() {
    let set_up = || {
        let server = Server::new("");
        list(&server, 1, &[ONE]);
        server.synced();
        server
    };
    let server = set_up();
    list(&server, 2, &[ONE, TWO]);
    applied(server.sync_try(None, 1));

    let server = set_up();
    let before = server.revision();
    let adopted = server.revise(Payload::Adopt).unwrap();
    assert_eq!(adopted, before + 1);
    assert!(record(&server).catalogs.is_empty());
    list(&server, 2, &[ONE, TWO]);
    assert_eq!(waits(server.plan()), HoldReason::ChangedElsewhere);
}

/// Test 13. A sync, then an edit that touches no member, then a new listing: the edit carries the
/// entry, so the plan applies. The control: the same listing right after the sync. Break: no
/// carry, so each revision holds only its own sync, and the plan waits.
#[test]
fn an_edit_that_touches_no_member_carries_the_entry() {
    let server = Server::new("");
    list(&server, 1, &[ONE]);
    server.synced();
    let synced = entry(&server, &catalog_id()).unwrap();
    list(&server, 2, &[ONE, TWO]);
    assert_eq!(adds(&ready(server.plan())), [id_of(TWO)]);

    server
        .revise(Payload::CreateFile {
            path: PathBuf::from("notes/edit.md"),
            content: "edit\n".into(),
        })
        .unwrap();
    assert_eq!(entry(&server, &catalog_id()), Some(synced));
    let (_, planned) = applied(server.sync_try(None, 1));
    assert_eq!(adds(&planned), [id_of(TWO)]);
}

/// Test 14. Each part of the id of a try changes it alone, and the same parts give the same id. A
/// new record at the same revision number changes it, and so does a new copy at the same serial.
/// Break: one run for each part, the part left out of the hash.
#[test]
fn each_part_of_the_id_of_a_try_changes_it_alone() {
    let catalog = catalog_id();
    let other = ZoneId::new("catalog-y").unwrap();
    let base = SyncParts {
        catalog: &catalog,
        serial: Serial::new(7),
        copy: [1; 32],
        base: Some(RecordTag {
            revision: Revision::new(4),
            record: [2; 16],
        }),
        plan: [3; 32],
        release: None,
        attempt: 1,
    };
    let id = catalog_sync_id(&base);
    assert_eq!(catalog_sync_id(&base), id);
    assert!(id.as_str().starts_with("catalog:"), "{id}");
    let changed = [
        (
            "the catalog",
            SyncParts {
                catalog: &other,
                ..base
            },
        ),
        (
            "the serial",
            SyncParts {
                serial: Serial::new(8),
                ..base
            },
        ),
        (
            "a new copy at the same serial",
            SyncParts {
                copy: [9; 32],
                ..base
            },
        ),
        (
            "a new record at the same revision",
            SyncParts {
                base: Some(RecordTag {
                    revision: Revision::new(4),
                    record: [8; 16],
                }),
                ..base
            },
        ),
        (
            "the revision",
            SyncParts {
                base: Some(RecordTag {
                    revision: Revision::new(5),
                    record: [2; 16],
                }),
                ..base
            },
        ),
        ("no base", SyncParts { base: None, ..base }),
        (
            "the plan",
            SyncParts {
                plan: [9; 32],
                ..base
            },
        ),
        (
            "a release of the plan",
            SyncParts {
                release: Some([3; 32]),
                ..base
            },
        ),
        ("the try", SyncParts { attempt: 2, ..base }),
    ];
    let mut ids = HashSet::from([id.clone()]);
    for (what, parts) in &changed {
        let changed = catalog_sync_id(parts);
        assert_ne!(changed, id, "{what}");
        ids.insert(changed);
    }
    assert_eq!(ids.len(), changed.len() + 1, "every id differs");
}

/// Test 15. A hand revision turns the catalog into a plain secondary zone at the same id and
/// deletes its members. A later revision makes it a secondary catalog again, and its first sync
/// applies. The control: the sync before the change of kind. Break: the carry keeps an entry by
/// the path of the `zone.toml` alone.
#[test]
fn a_change_of_kind_at_the_same_id_drops_the_entry() {
    let server = Server::new("");
    list(&server, 1, &[ONE]);
    server.synced();
    assert!(entry(&server, &catalog_id()).is_some());
    server
        .revise(Payload::Batch(vec![
            Payload::ReplaceFile {
                path: meta_path(&catalog_id()),
                content: "name = \"catalog.test\"\nkind = \"secondary\"\n\
                          primaries = [\"192.0.2.53\"]\n"
                    .into(),
            },
            Payload::DeleteFile {
                path: meta_path(&id_of(ONE)),
            },
        ]))
        .unwrap();
    assert!(server.meta(&catalog_id()).is_some(), "the path stays");
    assert!(entry(&server, &catalog_id()).is_none());

    server
        .revise(Payload::ReplaceFile {
            path: meta_path(&catalog_id()),
            content: CATALOG_META.into(),
        })
        .unwrap();
    list(&server, 5, &[ONE]);
    let (_, planned) = applied(server.sync_try(None, 1));
    assert_eq!(adds(&planned), [id_of(ONE)]);
}

/// Test 16. A crash after the row and before the mark spends try 1 with the window full but for
/// one name. At a later moment the window is empty, so the plan of try 1 adds both names, and it
/// applies with a new id. The control: the plan with the full window. Break: the id leaves out the
/// digest of the plan, so the new plan gets `AlreadyFailed`.
#[test]
fn a_new_plan_at_the_same_try_is_another_command() {
    let mut server = Server::new("");
    list(&server, 1, &[ONE, TWO]);
    let before = server.revision();
    let now = server.now();
    let full = server
        .manager()
        .zones()
        .catalog_plan(&catalog_id(), 199, UnixSeconds::new(now))
        .unwrap();
    assert_eq!(ready(full).add().len(), 1, "the window takes one name");
    crashed(&mut server, CrashBefore::Mark, |server| {
        let now = server.now();
        let _ = server.sync_try_at(None, 1, 199, now);
    });
    assert_eq!(server.revision(), before);
    let spent = server
        .manager()
        .control
        .revisions(None, 1)
        .unwrap()
        .remove(0);
    assert_eq!(spent.state, CommandState::Failed);

    let later = server.now() + 3_600;
    let synced = server.sync_try_at(None, 1, 0, later).unwrap();
    let Synced::Applied { applied, planned } = synced else {
        panic!("the new plan did not apply: {synced:?}");
    };
    assert_ne!(applied.id, spent.id);
    assert_eq!(planned.add().len(), 2);
}
