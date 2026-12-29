//! The list of the servers of a zone that a person stated.

use std::net::SocketAddr;

use super::ends::ends;
use super::restore::{alone, asks, ledger, merged, sign};
use super::rollovers::said;
use super::*;
use crate::{AuditState, OverrideWay};

fn later(seconds: i64) -> UnixSeconds {
    UnixSeconds::new(NOW + seconds)
}

/// The server `host` of the test, at the port 53.
fn at(host: usize) -> SocketAddr {
    let [high, low] = u16::try_from(host).unwrap().to_be_bytes();
    SocketAddr::from(([192, 0, high, low], 53))
}

/// State `servers` for `name`, whose step has the goal `goal`, under the command `id`.
fn states(
    store: &SerialWitness,
    (id, name, goal): (&str, &str, u64),
    servers: &[SocketAddr],
    now: UnixSeconds,
) -> Result<u64, StoreError> {
    let (command, name) = (command(id), apex(name));
    store.state_list(
        &said(&command, &name, goal),
        servers,
        &basis(store, AFTER),
        now,
    )
}

fn list(servers: &[SocketAddr], number: u64, at: UnixSeconds, is_void: bool) -> StatedList {
    StatedList {
        apex: apex("a.test"),
        servers: servers.iter().copied().collect(),
        number,
        at,
        is_void,
    }
}

/// The same list again, in any order, keeps its number and its time. Another list takes the place of the
/// one before, and so does the same list once it is void. Each command has its receipt.
/// Breaks: each command gives a new number. A void list stays void when a person states it again. Two
/// lists stand for one apex.
#[test]
fn a_list_keeps_its_number_until_it_changes_or_is_void() {
    let (_dir, store) = store();
    sign(&store, "a.test");
    let six = SocketAddr::from(([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1], 5353));
    let own = |id: &'static str| (id, "a.test", 0);
    let stands = |expected| assert_eq!(rows(&store).lists, [expected]);

    assert_eq!(states(&store, own("one"), &[six, at(1)], AT).unwrap(), 1);
    stands(list(&[at(1), six], 1, AT, false));
    let again = [at(1), six, at(1)];
    assert_eq!(states(&store, own("two"), &again, later(1)).unwrap(), 1);
    stands(list(&[at(1), six], 1, AT, false));
    assert_eq!(states(&store, own("three"), &[at(1)], later(2)).unwrap(), 2);
    stands(list(&[at(1)], 2, later(2), false));

    let (name, now) = (apex("a.test"), basis(&store, BEFORE));
    assert!(store.void_list(&now, &name, 2).unwrap());
    stands(list(&[at(1)], 2, later(2), true));
    assert_eq!(states(&store, own("four"), &[at(1)], later(3)).unwrap(), 3);
    stands(list(&[at(1)], 3, later(3), false));
    for id in ["one", "two", "three", "four"] {
        let receipt = store.decision(&command(id)).unwrap().unwrap();
        assert_eq!(receipt.head.kind, DecisionKind::Said, "{id}");
    }
}

/// A look that sees a server outside the list makes it void before the row of the command has its end. The
/// row of the list stays, and the command still ends as applied. The look says it once. A look that read an
/// earlier list, or that read another state of the zones, changes nothing.
/// Breaks: the look deletes the row. It does not name the list that it read.
#[test]
fn a_void_list_stays_and_its_command_is_applied() {
    let (_dir, store) = store();
    sign(&store, "a.test");
    let (_ledger_dir, ledger) = ledger();
    let name = apex("a.test");
    asks(&ledger, "c", &name, OverrideWay::StateList, [3; 16]);
    states(&store, ("before", "a.test", 0), &[at(1)], AT).unwrap();
    states(&store, ("c", "a.test", 0), &[at(1), at(2)], AT).unwrap();

    let now = basis(&store, BEFORE);
    assert!(!store.void_list(&now, &name, 1).unwrap());
    assert!(!store.void_list(&now, &apex("b.test"), 2).unwrap());
    let lost = SigningBasis {
        lost: Some(AT),
        ..now
    };
    let stale = store.void_list(&lost, &name, 2);
    assert!(
        matches!(stale, Err(StoreError::SigningStale { .. })),
        "{stale:?}"
    );
    assert_eq!(rows(&store).lists, [list(&[at(1), at(2)], 2, AT, false)]);

    assert!(store.void_list(&now, &name, 2).unwrap());
    assert!(!store.void_list(&now, &name, 2).unwrap());
    assert_eq!(rows(&store).lists, [list(&[at(1), at(2)], 2, AT, true)]);
    let row = ledger.signing_override(&command("c")).unwrap().unwrap();
    assert_eq!(row.state, AuditState::Received);
    let receipt = store.decision(&row.command).unwrap().unwrap();
    assert!(receipt.carried_out(&row).is_some());
    assert_eq!(receipt.head.end.unwrap().result, DecisionResult::Applied);
}

/// A list with no server or with the port 0, one of more servers than a look asks, and one for another
/// step than the person saw are refused, and each writes nothing. The most servers go in and read back.
/// Breaks: no limit. An empty list stands, and says that nobody has the zone. The step is not compared.
#[test]
fn a_list_that_says_nothing_or_too_much_is_refused() {
    let (dir, store) = store();
    sign(&store, "a.test");
    let six = |host: usize| {
        let host = u16::try_from(host).unwrap();
        SocketAddr::from((
            [
                0xffff,
                0xffff,
                0xffff,
                0xffff,
                0xffff,
                0xffff,
                0xffff,
                0xff00 + host,
            ],
            65535,
        ))
    };
    let most: Vec<SocketAddr> = (0..=MAX_SERVERS_OF_APEX).map(six).collect();
    let before = dump(&store.lock());
    let port_0 = [at(1), SocketAddr::from(([192, 0, 2, 1], 0))];
    for servers in [&[][..], &port_0] {
        let refused = states(&store, ("c", "a.test", 0), servers, AT);
        assert!(
            matches!(refused, Err(StoreError::SigningRefused { .. })),
            "{refused:?}"
        );
    }
    let full = states(&store, ("c", "a.test", 0), &most, AT);
    assert!(
        matches!(
            full,
            Err(StoreError::SigningFull {
                count: 65,
                limit: 64,
                ..
            })
        ),
        "{full:?}"
    );
    let stale = states(&store, ("c", "a.test", 7), &[at(1)], AT);
    assert!(
        matches!(stale, Err(StoreError::SigningStale { .. })),
        "{stale:?}"
    );
    assert_eq!(dump(&store.lock()), before);

    states(&store, ("c", "a.test", 0), &most[1..], AT).unwrap();
    drop(store);
    let store = SerialWitness::open(dir.path()).unwrap();
    assert_eq!(rows(&store).lists, [list(&most[1..], 1, AT, false)]);
}

/// The list is about the zone: a new goal and a new key file leave it. The end of the signing deletes the
/// one of its apex alone, and a restore deletes each one and brings in none.
/// Breaks: the list ends with a step. It outlives the signing, and a later start of signing counts it. A
/// restore keeps it.
#[test]
fn a_list_ends_with_the_signing_and_with_a_restore() {
    let (_dir, store) = store();
    let at_each = [("a", "a.test", 0), ("b", "b.test", 0)];
    for own in at_each {
        sign(&store, own.1);
        states(&store, own, &[at(1)], AT).unwrap();
    }
    let (name, chooses) = (apex("a.test"), command("goal"));
    let now = basis(&store, AFTER);
    store
        .choose_goal(&said(&chooses, &name, 0), GoalChoice::Finish, &now, AT)
        .unwrap();
    assert_eq!(rows(&store).lists.len(), 2, "a goal");

    let on = |serial| BaseRow {
        digest: Some([2; 32]),
        ..base(serial)
    };
    let other = SigningTarget {
        key_before: Some([5; 32]),
        key_after: Some([6; 32]),
        ..signed("a.test", Some(on(6)), 7)
    };
    let settles = |id: &str, target| {
        let new = decision(id, GENERATION, vec![target]);
        store.decides(&new, AT).unwrap();
        store
            .settles(&command(id), std::slice::from_ref(&name), AT)
            .unwrap();
    };
    settles("key", other);
    let held = rows(&store);
    assert_eq!(
        (held.rollovers.len(), held.lists.len()),
        (0, 2),
        "a key file"
    );

    let ends = SigningTarget {
        key_before: Some([6; 32]),
        ..ends("a.test", on(7), 8)
    };
    settles("end", ends);
    let left: Vec<_> = rows(&store).lists.into_iter().map(|of| of.apex).collect();
    assert_eq!(left, [apex("b.test")]);

    let none = |_: &[u8], _: Option<&[u8; 32]>| HoldWord::None;
    for with_archive in [false, true] {
        let ((_dir, local), (_copy_dir, copy)) = (super::store(), super::store());
        for store in [&local, &copy] {
            sign(store, "a.test");
            states(store, ("a", "a.test", 0), &[at(1)], AT).unwrap();
        }
        let restore = restore_of(ID, true, &none);
        match with_archive {
            false => drop(alone(&local, &restore)),
            true => drop(merged(&local, &copy, &restore, later(100))),
        }
        assert_eq!(rows(&local).lists, [], "{with_archive}");
    }
}
