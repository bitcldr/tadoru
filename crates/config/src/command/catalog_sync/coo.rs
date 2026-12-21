//! A `coo` between two secondary catalog zones of this server, through a started server: the move
//! with the same label, the replacement and the reset at one id, a `coo` taken back, an old catalog
//! that is broken or expired, a target that this server does not read, both orders of the loads,
//! a ring of `coo`, the silence after a move, and the crashes around it. X is `x.test`, the other
//! catalog, and Y is `catalog.test`, the catalog that [`Server`] syncs. Each test names its planted
//! break.

use std::path::PathBuf;
use tadoru_core::UnixSeconds;

use tadoru_core::CommandState;
use zone::ZoneId;
use zone::catalog::{Catalog, MembersDigest, Planned, Reason};

use super::fixture::{Listed, Server, WEEK, catalog_id, copy_of, member, name};
use super::records::{entry, record};
use super::tests::{
    AFTER_RESET, BEFORE_RESET, FAIL_AFTER_REMOVAL, ONE, TWO, applied, ended, id_of, list,
    load_member, meta_path, other_id, ready, refusal, row, rows, seed_rows, stop, unloaded,
};
use super::{BEFORE_SYNC_LOCK, PlanRead, SyncEnded, SyncTry, Synced};
use crate::command::{CRASH_BEFORE, CommandError, ConfigManager, CrashBefore, Payload};

/// The profile `g` of Y, which X does not have.
const PROFILE_G: &str = "[[group]]\nname = \"g\"\n";

/// [`ONE`] as Y lists it, in the group `g`.
const ONE_IN_G: Listed<'static> = ("m1", "one.partner.example", &["g"]);

/// The lines of the operator that the file of a member keeps.
const OPERATOR: &str = "# Kept by the operator.\nmin_refresh = 600\n";

/// One member of a listing: its label, its name, and the apex that its `coo` names.
type Entry<'a> = (&'a str, &'a str, Option<&'a str>);

/// The copy of the catalog zone `id` at `apex` and `serial` that lists `members`, with the version
/// `version`.
fn listing(
    id: ZoneId,
    apex: &str,
    serial: u32,
    version: &str,
    members: &[Entry<'_>],
) -> zone::copy::Copy {
    let mut text = format!(
        "$TTL 0\n@ IN SOA invalid. invalid. {serial} 3600 600 {WEEK} 0\n@ IN NS invalid.\n\
         version IN TXT \"{version}\"\n"
    );
    for (label, zone, coo) in members {
        text.push_str(&format!("{label}.zones IN PTR {zone}.\n"));
        if let Some(to) = coo {
            text.push_str(&format!("coo.{label}.zones IN PTR {to}.\n"));
        }
    }
    copy_of(id, name(apex), &text)
}

/// The copy of X at `serial` that lists `members`.
fn x_copy(serial: u32, members: &[Entry<'_>]) -> zone::copy::Copy {
    listing(other_id(), "x.test", serial, "2", members)
}

/// The copy of Y at `serial` that lists `members`.
fn y_copy(serial: u32, members: &[Entry<'_>]) -> zone::copy::Copy {
    listing(catalog_id(), "catalog.test", serial, "2", members)
}

/// Make X, whose scope is `member_names`.
fn make_x(server: &Server, member_names: &str) {
    server
        .revise(Payload::CreateFile {
            path: meta_path(&other_id()),
            content: format!(
                "name = \"x.test\"\nkind = \"secondary_catalog\"\nprimaries = [\"192.0.2.53\"]\n\
                 member_names = [{member_names}]\n"
            ),
        })
        .unwrap();
}

/// Try `attempt` of a sync of X now.
fn sync_x(server: &Server, attempt: u32) -> Result<Synced, CommandError> {
    let sync = SyncTry {
        catalog: other_id(),
        release: None,
        attempt,
    };
    let now = server.now();
    server
        .manager()
        .zones()
        .submit_catalog_sync(sync, 0, UnixSeconds::new(now))
}

/// The plan of X now.
fn plan_of_x(server: &Server) -> PlanRead {
    let now = server.now();
    server
        .manager()
        .zones()
        .catalog_plan(&other_id(), 0, UnixSeconds::new(now))
        .unwrap()
}

/// The plan of Y at `now`.
fn plan_at(server: &Server, now: i64) -> PlanRead {
    server
        .manager()
        .zones()
        .catalog_plan(&catalog_id(), 0, UnixSeconds::new(now))
        .unwrap()
}

/// The ending of a sync that wrote nothing, where the plan is empty.
fn empty(synced: Result<Synced, CommandError>) -> Planned {
    match ended(synced) {
        SyncEnded::Empty(planned) => planned,
        other => panic!("no empty plan: {other:?}"),
    }
}

/// The digest of the members `members` of a catalog, each an id, a name and a label.
fn digest_of(members: &[(ZoneId, &str, &str)]) -> [u8; 32] {
    let named: Vec<_> = members
        .iter()
        .map(|(id, zone, label)| {
            (
                id.clone(),
                name(zone),
                zone::catalog::Label::new(label.as_bytes()).unwrap(),
            )
        })
        .collect();
    *MembersDigest::of(named.iter().map(|(id, zone, label)| (id, zone, label))).as_bytes()
}

/// The `member_of` that the file of member `id` names in the revision in force.
fn owner(server: &Server, id: &ZoneId) -> String {
    let meta = server.meta(id).unwrap_or_else(|| panic!("no member {id}"));
    let line = meta
        .lines()
        .find(|line| line.starts_with("member_of"))
        .unwrap_or_else(|| panic!("{meta}"));
    line.trim_start_matches("member_of = ")
        .trim_matches('"')
        .to_owned()
}

/// A server where X made [`ONE`] at `m1` and [`TWO`] at `m2`, the file of [`ONE`] holds the lines
/// of the operator, and [`ONE`] holds a loaded copy. Y has the profile `g`.
fn in_x() -> Server {
    let server = Server::new(PROFILE_G);
    make_x(&server, "\"partner.example\"");
    server
        .load(
            &other_id(),
            x_copy(5, &[(ONE.0, ONE.1, None), (TWO.0, TWO.1, None)]),
        )
        .unwrap();
    let (_, planned) = applied(sync_x(&server, 1));
    assert_eq!(planned.add().len(), 2, "{planned:?}");
    let one = id_of(ONE);
    let meta = server.meta(&one).unwrap();
    server
        .revise(Payload::ReplaceFile {
            path: meta_path(&one),
            content: format!("{meta}{OPERATOR}"),
        })
        .unwrap();
    load_member(&server, ONE, 5);
    assert_eq!(server.book(&one).map(|(_, held)| held), Some(true));
    server
}

/// The copy of X at `serial` with [`ONE`] given a `coo` to Y, beside [`TWO`].
fn x_with_coo(serial: u32) -> zone::copy::Copy {
    x_copy(
        serial,
        &[(ONE.0, ONE.1, Some("catalog.test")), (TWO.0, TWO.1, None)],
    )
}

/// Test 1. A move with the same label keeps the id, the generation and the copy of the member, and
/// the keys and the comment of the operator, and writes `member_of`, the first line and the groups
/// of the profiles of Y. X is then silent for the name. After a restart, the member of Y loads its
/// copy from the disk, the record keeps the members of X and of Y, and both plans are empty. X then
/// drops the member, and removes nothing. The control: with no `coo`, a clash and no row. Break:
/// the change of a move writes no `member_of`. Second break: the changes of a move join the fresh
/// members, so the book drops the held copy of the member.
#[test]
fn a_move_with_the_same_label_keeps_the_member() {
    let mut server = in_x();
    let one = id_of(ONE);
    let (generation, _) = server.book(&one).unwrap();
    list(&server, 1, &[ONE_IN_G]);
    // The control: X gives no `coo`.
    let count = rows(&server);
    let clash = empty(server.sync_as("no-coo"));
    assert!(
        matches!(refusal(&clash, ONE.1), Some(Reason::Clash { .. })),
        "{clash:?}"
    );
    assert_eq!(rows(&server), count);

    server.load(&other_id(), x_with_coo(6)).unwrap();
    let (_, planned) = applied(server.sync_as("moved"));
    assert_eq!(planned.change().len(), 1, "{planned:?}");
    assert_eq!(planned.change()[0].catalog(), Some(&catalog_id()));
    assert!(planned.add().is_empty() && planned.remove().is_empty());
    let arrived = &planned.arrived()[0];
    assert_eq!(
        (arrived.from(), arrived.was(), arrived.kept()),
        (&other_id(), &one, true)
    );
    assert_eq!(
        record(&server)
            .catalogs
            .sync
            .as_ref()
            .map(|sync| sync.new_names),
        Some(0)
    );
    let meta = server.meta(&one).unwrap();
    assert!(
        meta.starts_with("# Written by the catalog zone catalog-test.\n"),
        "{meta}"
    );
    assert!(meta.contains("member_of = \"catalog-test\""), "{meta}");
    assert!(meta.contains("member_groups = [\"g\"]"), "{meta}");
    assert!(meta.contains(OPERATOR), "{meta}");
    assert_eq!(server.book(&one), Some((generation, true)));
    assert!(server.copy_file(&one));
    let silent = ready(plan_of_x(&server));
    assert!(
        refusal(&silent, ONE.1).is_none() && silent.is_empty(),
        "{silent:?}"
    );
    let y_members = digest_of(&[(one.clone(), ONE.1, ONE.0)]);
    let x_members = digest_of(&[(id_of(TWO), TWO.1, TWO.0)]);
    assert_eq!(entry(&server, &catalog_id()), Some(y_members));
    assert_eq!(entry(&server, &other_id()), Some(x_members));

    server.restart();
    assert_eq!(owner(&server, &one), "catalog-test");
    assert!(server.meta(&one).unwrap().contains(OPERATOR));
    assert!(stop(&server, &one).is_none(), "the member serves its copy");
    assert_eq!(server.book(&one).map(|(_, held)| held), Some(true));
    assert_eq!(entry(&server, &catalog_id()), Some(y_members));
    assert_eq!(entry(&server, &other_id()), Some(x_members));
    assert!(ready(server.plan()).is_empty());
    assert!(ready(plan_of_x(&server)).is_empty());

    server
        .load(&other_id(), x_copy(7, &[(TWO.0, TWO.1, None)]))
        .unwrap();
    let dropped = ready(plan_of_x(&server));
    assert!(
        dropped.is_empty() && dropped.refused().is_empty(),
        "{dropped:?}"
    );
}

/// Test 2. A move with another label replaces the member: the directory of the old id goes, and
/// the new id is a member of Y with no copy and no key of the operator. The record holds no new
/// name and the members of X after the move. Break: a replacement of row 7 leaves the member of X
/// out of the removals.
#[test]
fn a_move_with_another_label_replaces_the_member() {
    let server = in_x();
    let (old, new) = (id_of(ONE), member(ONE.1, "m9"));
    server.load(&other_id(), x_with_coo(6)).unwrap();
    list(&server, 1, &[("m9", ONE.1, &[])]);
    assert_eq!(ready(server.plan()).remove(), std::slice::from_ref(&old));
    let (_, planned) = applied(server.sync_as("replaced"));
    assert_eq!(planned.remove(), std::slice::from_ref(&old));
    assert_eq!(planned.add()[0].id(), &new);
    assert!(planned.reset().is_empty());
    assert!(server.meta(&old).is_none());
    assert_eq!(owner(&server, &new), "catalog-test");
    assert!(!server.meta(&new).unwrap().contains(OPERATOR));
    assert!(!server.copy_file(&new));
    assert_eq!(server.book(&new).map(|(_, held)| held), Some(false));
    let sync = record(&server).catalogs.sync.unwrap();
    assert_eq!(sync.new_names, 0);
    assert_eq!(
        entry(&server, &other_id()),
        Some(digest_of(&[(id_of(TWO), TWO.1, TWO.0)]))
    );
}

/// Test 2, the budget. A replacement of row 7 costs no new name, with no row of its apex in the
/// witness and the window spent: [`TWO`] never loaded, the witness holds no row of its apex, and
/// the sync takes `NEW_APEXES` new names in the window. The control: a new name of the same sync
/// is refused `witness-budget`. Break: leave the check of a replacement out of the budget.
#[test]
fn a_replacement_by_coo_costs_no_new_name() {
    let server = in_x();
    seed_rows(&server, 1_000, &[]);
    let witnessed = server.manager().witness_serials.load_full().unwrap();
    assert!(!witnessed.contains_key(&name(TWO.1).wire().to_ascii_lowercase()));
    server
        .load(
            &other_id(),
            x_copy(
                6,
                &[(ONE.0, ONE.1, None), (TWO.0, TWO.1, Some("catalog.test"))],
            ),
        )
        .unwrap();
    server
        .load(
            &catalog_id(),
            y_copy(
                1,
                &[("m8", TWO.1, None), ("m3", "three.partner.example", None)],
            ),
        )
        .unwrap();
    let now = server.now();
    let synced = server.sync_try_at(None, 1, zone::catalog::NEW_APEXES, now);
    let (_, planned) = applied(synced);
    assert_eq!(planned.add()[0].id(), &member(TWO.1, "m8"), "{planned:?}");
    assert_eq!(planned.remove(), [id_of(TWO)]);
    assert_eq!(planned.new_names(), 0);
    assert_eq!(
        refusal(&planned, "three.partner.example"),
        Some(Reason::WitnessBudget)
    );
}

/// A server where X made `example.com` at `x699065`, and the member holds a loaded copy.
fn example_in_x() -> Server {
    let server = Server::new("");
    make_x(&server, "\"example.com\"");
    server
        .load(
            &other_id(),
            x_copy(5, &[(BEFORE_RESET.0, BEFORE_RESET.1, None)]),
        )
        .unwrap();
    applied(sync_x(&server, 1));
    load_member(&server, BEFORE_RESET, 5);
    server
}

/// The copy of X at `serial` with `example.com` at `x903718` and a `coo` to Y: a new epoch.
fn x_new_epoch(serial: u32) -> zone::copy::Copy {
    x_copy(
        serial,
        &[(AFTER_RESET.0, AFTER_RESET.1, Some("catalog.test"))],
    )
}

/// Test 2b. A new epoch beside the `coo`, in both orders: both labels give one id, so the member
/// resets at its id. X first resets it under X, and Y then moves it. Y first replaces it at once.
/// Both end with the id a member of Y at the new label, with a new generation and no copy, and
/// both plans empty. After a restart, the member of Y starts unloaded, and both plans are still
/// empty. Break: keep the state where the labels of X and Y agree, whatever `member_label` says.
#[test]
fn a_new_epoch_beside_the_coo_resets_the_member_in_both_orders() {
    let one = id_of(BEFORE_RESET);
    assert_eq!(one, id_of(AFTER_RESET));
    assert_eq!(one.as_str(), "example-com-ojqaajpr");
    for x_first in [true, false] {
        let mut server = example_in_x();
        let (generation, held) = server.book(&one).unwrap();
        assert!(held);
        server.load(&other_id(), x_new_epoch(6)).unwrap();
        if x_first {
            let (_, planned) = applied(sync_x(&server, 2));
            assert_eq!(planned.reset(), std::slice::from_ref(&one), "{planned:?}");
            assert_eq!(planned.moving()[0].id(), &one);
        }
        list(&server, 1, &[AFTER_RESET]);
        let (_, planned) = applied(server.sync_as("moved"));
        match x_first {
            true => assert_eq!(planned.change()[0].catalog(), Some(&catalog_id())),
            false => assert_eq!(planned.reset(), std::slice::from_ref(&one), "{planned:?}"),
        }
        let meta = server.meta(&one).unwrap();
        assert!(
            meta.contains("member_of = \"catalog-test\""),
            "{x_first}: {meta}"
        );
        assert!(
            meta.contains("member_label = \"x903718\""),
            "{x_first}: {meta}"
        );
        let (now, held) = server.book(&one).unwrap();
        assert!(now != generation && !held, "{x_first}");
        assert!(!server.copy_file(&one), "{x_first}");
        assert!(ready(server.plan()).is_empty(), "{x_first}");
        assert!(ready(plan_of_x(&server)).is_empty(), "{x_first}");

        server.restart();
        assert_eq!(owner(&server, &one), "catalog-test");
        assert_eq!(stop(&server, &one), unloaded(), "{x_first}");
        assert!(!server.copy_file(&one));
        assert!(ready(server.plan()).is_empty(), "{x_first}");
        assert!(ready(plan_of_x(&server)).is_empty(), "{x_first}");
    }
}

/// Test 3. A `coo` that X took back before Y listed the member moves nothing: a clash, no row,
/// and the member stays in X with its copy. The same where X takes it back after a read of the
/// plan of Y that showed the move, before the sync takes the lock. The control: the `coo` stays,
/// and Y moves the member. Break: row 7 takes any listing of the name by X, with no check of the
/// target of its `coo`.
#[test]
fn a_coo_taken_back_moves_nothing() {
    let server = in_x();
    let one = id_of(ONE);
    server.load(&other_id(), x_with_coo(6)).unwrap();
    server
        .load(
            &other_id(),
            x_copy(7, &[(ONE.0, ONE.1, None), (TWO.0, TWO.1, None)]),
        )
        .unwrap();
    list(&server, 1, &[ONE]);
    let count = rows(&server);
    let clash = empty(server.sync_as("taken-back"));
    assert!(
        matches!(refusal(&clash, ONE.1), Some(Reason::Clash { .. })),
        "{clash:?}"
    );
    assert_eq!(rows(&server), count);
    assert_eq!(owner(&server, &one), "catalog-x");
    assert_eq!(server.book(&one).map(|(_, held)| held), Some(true));

    // Taken back after the read of the plan, before the lock.
    server.load(&other_id(), x_with_coo(8)).unwrap();
    assert_eq!(ready(server.plan()).change().len(), 1);
    let now = server.now();
    let load = server.copy_load(
        &other_id(),
        x_copy(9, &[(ONE.0, ONE.1, None), (TWO.0, TWO.1, None)]),
        now,
    );
    BEFORE_SYNC_LOCK.with(|step| {
        *step.borrow_mut() = Some(Box::new(move |manager: &ConfigManager| {
            manager
                .zones()
                .load_copy(load, UnixSeconds::new(now))
                .unwrap();
        }));
    });
    let late = empty(server.sync_as("late"));
    assert!(
        matches!(refusal(&late, ONE.1), Some(Reason::Clash { .. })),
        "{late:?}"
    );
    assert_eq!(rows(&server), count);
    assert_eq!(owner(&server, &one), "catalog-x");

    // The control.
    server.load(&other_id(), x_with_coo(10)).unwrap();
    applied(server.sync_as("moved"));
    assert_eq!(owner(&server, &one), "catalog-test");
}

/// The member of a plan of Y that waits for nothing, at `now`.
fn plan_of_y_at(server: &Server, now: i64) -> Planned {
    ready(plan_at(server, now))
}

/// Test 4. An old catalog that is broken or expired leaves its `coo` unchecked, so the member is a
/// clash, and the plan of Y is still a plan. The broken copy of X has the version 1 and still
/// lists the member with its `coo` to Y. The expired copy of X loaded with a deadline of 100
/// seconds, and Y plans after it, inside its own deadline. The control of each: X reads, and the
/// plan of Y moves the member. Breaks: leave the version check out of the reader of a catalog, and
/// leave the deadline check out of the read of a copy of a catalog.
#[test]
fn a_broken_or_expired_old_catalog_leaves_its_coo_unchecked() {
    let clash = |planned: &Planned| {
        assert!(
            matches!(refusal(planned, ONE.1), Some(Reason::Clash { .. })),
            "{planned:?}"
        );
        assert!(planned.change().is_empty(), "{planned:?}");
    };
    // Broken.
    let server = in_x();
    list(&server, 1, &[ONE]);
    let broken = listing(
        other_id(),
        "x.test",
        6,
        "1",
        &[(ONE.0, ONE.1, Some("catalog.test")), (TWO.0, TWO.1, None)],
    );
    server.load(&other_id(), broken).unwrap();
    clash(&ready(server.plan()));
    // The copy that X holds is broken by its version alone.
    let held = server.manager().zones().held_copy(&other_id()).unwrap();
    assert!(matches!(
        Catalog::read(held.copy().zone()),
        Err(zone::catalog::Broken::Version { .. })
    ));
    server.load(&other_id(), x_with_coo(7)).unwrap();
    assert_eq!(ready(server.plan()).change().len(), 1);

    // Expired.
    let server = in_x();
    list(&server, 1, &[ONE]);
    let loaded = server.load_until(&other_id(), x_with_coo(6), 100);
    assert_eq!(plan_of_y_at(&server, loaded + 50).change().len(), 1);
    clash(&plan_of_y_at(&server, loaded + 200));
}

/// A `coo` from X to Y where one of the two holds a copy that its new `primary_key` did not sign.
/// X unproven: Y finds its `coo` unchecked, a clash, as for an expired X. Y unproven: Y plans
/// nothing, and the member stays in X. The control: both proven, the move plans. Break:
/// `read_catalog` with no check of the proof.
#[test]
fn a_coo_with_an_unproven_catalog_moves_nothing() {
    let keyed = |server: &Server, id: ZoneId, head: String| {
        server
            .revise(Payload::ReplaceFile {
                path: meta_path(&id),
                content: format!("{head}primary_key = \"k.test\"\n"),
            })
            .unwrap();
    };
    let x_head = String::from(
        "name = \"x.test\"\nkind = \"secondary_catalog\"\nprimaries = [\"192.0.2.53\"]\n\
         member_names = [\"partner.example\"]\n",
    );
    // The control.
    let server = in_x();
    list(&server, 1, &[ONE]);
    server.load(&other_id(), x_with_coo(6)).unwrap();
    assert_eq!(ready(server.plan()).change().len(), 1);

    // X unproven.
    let server = in_x();
    list(&server, 1, &[ONE]);
    server.load(&other_id(), x_with_coo(6)).unwrap();
    keyed(&server, other_id(), x_head);
    let planned = ready(server.plan());
    assert!(
        matches!(refusal(&planned, ONE.1), Some(Reason::Clash { .. })),
        "{planned:?}"
    );
    assert!(planned.change().is_empty(), "{planned:?}");

    // Y unproven.
    let server = in_x();
    list(&server, 1, &[ONE]);
    server.load(&other_id(), x_with_coo(6)).unwrap();
    server
        .revise(Payload::ReplaceFile {
            path: meta_path(&catalog_id()),
            content: format!(
                "{}primary_key = \"k.test\"\n{PROFILE_G}",
                super::fixture::CATALOG_META
            ),
        })
        .unwrap();
    assert_eq!(
        server.plan(),
        PlanRead::Unplanned(super::Unplanned::Unproven)
    );
    assert_eq!(owner(&server, &id_of(ONE)), other_id().as_str());
}

/// Test 5. A `coo` to a catalog that this server does not read, and one to a produced catalog of
/// this server: each member stays in X, in `moving` with its target, and the plan of X is empty,
/// with no row. The control: with no `coo`, nothing is moving. Break: row 5 leaves out its
/// `moving`.
#[test]
fn a_coo_to_a_catalog_that_this_server_does_not_read_stays_moving() {
    let server = in_x();
    server
        .revise(Payload::CreateFile {
            path: PathBuf::from("zones/produced/zone.toml"),
            content: String::from("name = \"produced.test\"\nkind = \"catalog\"\n"),
        })
        .unwrap();
    let plain = ready(plan_of_x(&server));
    assert!(plain.moving().is_empty() && plain.is_empty(), "{plain:?}");
    server
        .load(
            &other_id(),
            x_copy(
                6,
                &[
                    (ONE.0, ONE.1, Some("elsewhere.invalid")),
                    (TWO.0, TWO.1, Some("produced.test")),
                ],
            ),
        )
        .unwrap();
    let count = rows(&server);
    let planned = empty(sync_x(&server, 2));
    let moving: Vec<_> = planned
        .moving()
        .iter()
        .map(|moving| (moving.id().clone(), moving.to().clone()))
        .collect();
    assert_eq!(
        moving,
        [
            (id_of(ONE), name("elsewhere.invalid")),
            (id_of(TWO), name("produced.test")),
        ]
    );
    assert_eq!(rows(&server), count);
    assert_eq!(owner(&server, &id_of(ONE)), "catalog-x");
    assert_eq!(server.book(&id_of(ONE)).map(|(_, held)| held), Some(true));
}

/// Test 6. Y lists the member before X gives the `coo`: a clash and no row. The load of X then lets
/// the plan of Y move the member at the same serial of Y, with a restart between the load of X and
/// the sync of Y too. The control, X before Y, gives the same file. Break: the plan of Y reads no
/// other catalog.
#[test]
fn the_new_catalog_loads_before_the_old_one() {
    let one = id_of(ONE);
    let moved = |restart: bool| {
        let mut server = in_x();
        list(&server, 1, &[ONE_IN_G]);
        let count = rows(&server);
        let clash = empty(server.sync_as("first"));
        assert!(matches!(refusal(&clash, ONE.1), Some(Reason::Clash { .. })));
        assert_eq!(rows(&server), count);
        server.load(&other_id(), x_with_coo(6)).unwrap();
        if restart {
            server.restart();
        }
        let PlanRead::Planned { serial, .. } = server.plan() else {
            panic!("Y plans");
        };
        assert_eq!(serial, dns_proto::Serial::new(1));
        applied(server.sync_as("moved"));
        assert_eq!(
            record(&server).catalogs.sync.unwrap().serial,
            dns_proto::Serial::new(1)
        );
        server.meta(&one).unwrap()
    };
    let control = {
        let server = in_x();
        server.load(&other_id(), x_with_coo(6)).unwrap();
        list(&server, 1, &[ONE_IN_G]);
        applied(server.sync_as("moved"));
        server.meta(&one).unwrap()
    };
    assert_eq!(moved(false), control);
    assert_eq!(moved(true), control);
}

/// Test 7. A ring of two: X and Y each give the member a `coo` to the other. Two rounds of the
/// syncs of Y and of X write nothing, the member stays in X, moving to Y, and Y refuses nothing.
/// The control: Y with no `coo` of its own moves the member in round 1, and round 2 writes
/// nothing. Break: leave the loop guard out of row 7.
#[test]
fn a_ring_of_two_moves_nothing() {
    for ring in [true, false] {
        let server = in_x();
        server.load(&other_id(), x_with_coo(6)).unwrap();
        let to = ring.then_some("x.test");
        server
            .load(&catalog_id(), y_copy(1, &[(ONE.0, ONE.1, to)]))
            .unwrap();
        for round in 0..2 {
            let count = rows(&server);
            let y = server.sync_as(&format!("y-{round}"));
            if !ring && round == 0 {
                applied(y);
            } else {
                let planned = empty(y);
                assert!(
                    refusal(&planned, ONE.1).is_none(),
                    "{ring} {round}: {planned:?}"
                );
            }
            let x = empty(sync_x(&server, 10 + round));
            match ring {
                true => {
                    assert_eq!(x.moving()[0].to(), &name("catalog.test"));
                    assert_eq!(rows(&server), count, "round {round}");
                }
                false => assert!(x.moving().is_empty() && x.refused().is_empty()),
            }
        }
        let want = if ring { "catalog-x" } else { "catalog-test" };
        assert_eq!(owner(&server, &id_of(ONE)), want);
    }
}

/// Test 8. After a move, X still lists the member with its `coo` to Y, and its plan is silent and
/// empty. The control: X lists the member with no `coo`, a clash. Break: leave the silence after a
/// move out of the plan.
#[test]
fn the_old_catalog_is_silent_after_the_move() {
    let server = in_x();
    server.load(&other_id(), x_with_coo(6)).unwrap();
    list(&server, 1, &[ONE]);
    applied(server.sync_as("moved"));
    let silent = ready(plan_of_x(&server));
    assert!(
        silent.refused().is_empty() && silent.moving().is_empty(),
        "{silent:?}"
    );
    assert!(silent.is_empty());
    server
        .load(
            &other_id(),
            x_copy(7, &[(ONE.0, ONE.1, None), (TWO.0, TWO.1, None)]),
        )
        .unwrap();
    let clash = ready(plan_of_x(&server));
    assert!(
        matches!(refusal(&clash, ONE.1), Some(Reason::Clash { .. })),
        "{clash:?}"
    );
}

/// The sync of Y with a crash at `at`, and a start after it.
fn crashed(server: &mut Server, at: CrashBefore) {
    CRASH_BEFORE.with(|crash| crash.set(Some(at)));
    let crashed =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| server.sync_as("crashed")));
    CRASH_BEFORE.with(|crash| crash.set(None));
    assert!(crashed.is_err(), "{at:?}: the crash came");
    server.restart();
}

/// Test 9. The crashes of a move. A move with the same label crashed before the mark: the old
/// revision runs, and the member is in X with its copy. Crashed before the flip: the start
/// activates the move, and the member is in Y, unloaded, with no copy file, and the record holds
/// the members of X and of Y. A reset at one id crashed before the mark: the member is in X at its
/// old label, and loads its copy. After each crash before the mark, the next try of the sync
/// applies, and the member is in Y. A failure after the deletion of the copies of the reset, then a restart: the
/// member is in X, unloaded, with no copy file. Break: a staged start compares the id and the name
/// of a member alone, so a moved member keeps its old copy.
#[test]
fn the_crashes_of_a_move() {
    let one = id_of(ONE);
    let moving = || {
        let server = in_x();
        server.load(&other_id(), x_with_coo(6)).unwrap();
        list(&server, 1, &[ONE]);
        server
    };
    let mut server = moving();
    let before = server.revision();
    crashed(&mut server, CrashBefore::Mark);
    assert_eq!(server.revision(), before);
    assert_eq!(row(&server, "crashed").unwrap().state, CommandState::Failed);
    assert_eq!(owner(&server, &one), "catalog-x");
    assert!(server.copy_file(&one));
    assert!(stop(&server, &one).is_none());
    applied(server.sync_as("after-the-crash"));
    assert_eq!(owner(&server, &one), "catalog-test");
    assert_eq!(server.book(&one).map(|(_, held)| held), Some(true));
    assert_eq!(row(&server, "crashed").unwrap().state, CommandState::Failed);

    let mut server = moving();
    let before = server.revision();
    crashed(&mut server, CrashBefore::Flip);
    assert_eq!(server.revision(), before + 1);
    assert_eq!(
        row(&server, "crashed").unwrap().state,
        CommandState::Activated
    );
    assert_eq!(owner(&server, &one), "catalog-test");
    assert!(!server.copy_file(&one));
    assert_eq!(stop(&server, &one), unloaded());
    assert_eq!(
        entry(&server, &catalog_id()),
        Some(digest_of(&[(one.clone(), ONE.1, ONE.0)]))
    );
    assert_eq!(
        entry(&server, &other_id()),
        Some(digest_of(&[(id_of(TWO), TWO.1, TWO.0)]))
    );

    // A reset at one id, Y first.
    let reset = id_of(BEFORE_RESET);
    let resetting = || {
        let server = example_in_x();
        server.load(&other_id(), x_new_epoch(6)).unwrap();
        list(&server, 1, &[AFTER_RESET]);
        server
    };
    let mut server = resetting();
    let before = server.revision();
    crashed(&mut server, CrashBefore::Mark);
    assert_eq!(server.revision(), before);
    assert_eq!(row(&server, "crashed").unwrap().state, CommandState::Failed);
    assert_eq!(owner(&server, &reset), "catalog-x");
    let meta = server.meta(&reset).unwrap();
    assert!(meta.contains("member_label = \"x699065\""), "{meta}");
    assert!(server.copy_file(&reset));
    assert!(stop(&server, &reset).is_none());
    applied(server.sync_as("after-the-crash"));
    assert_eq!(owner(&server, &reset), "catalog-test");
    let meta = server.meta(&reset).unwrap();
    assert!(meta.contains("member_label = \"x903718\""), "{meta}");
    assert!(!server.copy_file(&reset));
    assert_eq!(server.book(&reset).map(|(_, held)| held), Some(false));
    assert_eq!(row(&server, "crashed").unwrap().state, CommandState::Failed);

    let mut server = resetting();
    let before = server.revision();
    FAIL_AFTER_REMOVAL.with(|fail| fail.set(true));
    let failed = server.sync_as("failed");
    FAIL_AFTER_REMOVAL.with(|fail| fail.set(false));
    assert!(
        matches!(failed, Err(CommandError::Storage(_))),
        "{failed:?}"
    );
    assert_eq!(row(&server, "failed").unwrap().state, CommandState::Failed);
    assert!(!server.copy_file(&reset));
    server.restart();
    assert_eq!(server.revision(), before);
    assert_eq!(owner(&server, &reset), "catalog-x");
    assert!(
        server
            .meta(&reset)
            .unwrap()
            .contains("member_label = \"x699065\"")
    );
    assert_eq!(stop(&server, &reset), unloaded());
}
