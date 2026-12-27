//! What the looks at the parents keep.

use std::net::SocketAddr;

use super::restore::{ledger, sign};
use super::*;

fn server(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

/// A wait with no time proved, in the boot 7.
fn begun(restore: Option<RestoreId>) -> RunningWait {
    RunningWait {
        restore,
        proved_ms: 0,
        boot_id: [7; 16],
        boot_ms: 100,
    }
}

fn a_wait(name: &str) -> SigningWait {
    SigningWait {
        apex: apex(name),
        kind: WaitKind::Ds,
        restore: None,
        key_identity: Some([5; 32]),
        serial: Some(6),
        needed_ms: 1_000,
        proved_ms: 0,
        boot_id: [7; 16],
        boot_ms: 100,
        goal: 3,
        revision: 0,
    }
}

fn look<'a>(apex: &'a [u8], ds_ttl: DsTtlSeen, named: &'a [SocketAddr]) -> ParentLook<'a> {
    ParentLook {
        apex,
        ds_ttl,
        named,
        begun: begun(None),
        cut: false,
    }
}

fn is_stale<T: std::fmt::Debug>(written: Result<T, StoreError>) -> bool {
    matches!(written, Err(StoreError::SigningStale { .. }))
}

/// The only wait, as a caller reads it.
fn held_wait(store: &SerialWitness) -> SigningWait {
    let mut waits = rows(store).waits;
    assert_eq!(waits.len(), 1);
    waits.remove(0)
}

/// Break: write over the row of a newer look, or end a wait that another look wrote.
#[test]
fn a_wait_is_written_only_over_the_row_that_was_read() {
    let (_dir, store) = store();
    sign(&store, "a.test");
    let now = basis(&store, AFTER);
    let wait = a_wait("a.test");
    let first = store
        .put_wait(&now, &wait, None, DsTtlSeen::default())
        .unwrap();
    assert!(is_stale(store.put_wait(
        &now,
        &wait,
        None,
        DsTtlSeen::default()
    )));
    let read = held_wait(&store);
    let later = SigningWait {
        proved_ms: 500,
        ..wait.clone()
    };
    let second = store
        .put_wait(&now, &later, Some(&read), DsTtlSeen::default())
        .unwrap();
    assert!(second > first);
    assert!(is_stale(store.put_wait(
        &now,
        &wait,
        Some(&read),
        DsTtlSeen::default()
    )));
    assert!(is_stale(store.end_wait(&now, &read, None, AT)));
    let read = held_wait(&store);
    assert_eq!((read.proved_ms, read.goal, read.revision), (500, 3, second));
    store.end_wait(&now, &read, None, AT).unwrap();
    assert!(rows(&store).waits.is_empty());
}

/// Break: compare the number of the writes alone, or give a number twice.
#[test]
fn a_row_that_replaces_another_is_not_the_one_that_was_read() {
    let (_dir, store) = store();
    sign(&store, "a.test");
    let now = basis(&store, AFTER);
    let wait = a_wait("a.test");
    store
        .put_wait(&now, &wait, None, DsTtlSeen::default())
        .unwrap();
    let read = held_wait(&store);
    store.end_wait(&now, &read, None, AT).unwrap();
    store
        .put_wait(&now, &wait, None, DsTtlSeen::default())
        .unwrap();
    assert!(is_stale(store.put_wait(
        &now,
        &wait,
        Some(&read),
        DsTtlSeen::default()
    )));
    assert!(is_stale(store.end_wait(&now, &read, None, AT)));
    let read = held_wait(&store);
    for other in [
        SigningWait {
            goal: 4,
            ..read.clone()
        },
        SigningWait {
            key_identity: Some([6; 32]),
            ..read.clone()
        },
        SigningWait {
            serial: Some(7),
            ..read.clone()
        },
        SigningWait {
            restore: Some(ID),
            ..read.clone()
        },
        SigningWait {
            kind: WaitKind::Dnskey,
            ..read.clone()
        },
    ] {
        assert!(
            is_stale(store.end_wait(&now, &other, None, AT)),
            "{other:?}"
        );
    }
    store.end_wait(&now, &read, None, AT).unwrap();
}

/// A reset and what the DS set of it showed are one write: a known TTL, or that it is not known.
/// Breaks: keep the TTL in a write of its own, so a cut keeps the reset and loses the TTL. Keep nothing
/// of a TTL that is not known.
#[test]
fn a_wait_and_the_ttl_that_reset_it_are_one_write() {
    for (seen, expected) in [
        (known(864_000), known(864_000)),
        (
            NO_TTL,
            DsTtlSeen {
                is_unknown: true,
                ..known(60)
            },
        ),
    ] {
        reset_with(seen, expected);
    }
}

fn reset_with(seen: DsTtlSeen, expected: DsTtlSeen) {
    let (dir, store) = store();
    sign(&store, "a.test");
    let now = basis(&store, AFTER);
    let wait = a_wait("a.test");
    store.put_wait(&now, &wait, None, known(60)).unwrap();
    assert_eq!(rows(&store).parents[0].ds_ttl, known(60));
    let before = dump(&store.lock());
    let read = held_wait(&store);
    // The TTL fails after the write of the wait. The trigger goes into the file, past the guard
    // of the store's own connection.
    let file = rusqlite::Connection::open(dir.path().join(sqlite_base::part::FILE)).unwrap();
    file.execute_batch(
        "CREATE TRIGGER no_ttl BEFORE UPDATE ON signing_parent
         BEGIN SELECT RAISE(ABORT, 'a stop'); END",
    )
    .unwrap();
    let later = SigningWait {
        proved_ms: 500,
        ..wait.clone()
    };
    store.put_wait(&now, &later, Some(&read), seen).unwrap_err();
    file.execute_batch("DROP TRIGGER no_ttl").unwrap();
    assert_eq!(dump(&store.lock()), before);
    assert_eq!(held_wait(&store), read);
    store.put_wait(&now, &wait, Some(&read), seen).unwrap();
    assert_eq!(rows(&store).parents[0].ds_ttl, expected);
    assert!(held_wait(&store).revision > read.revision);
}

/// Break: take no look at what stands when a look writes.
#[test]
fn a_look_after_a_restore_writes_nothing() {
    let (_dir, store) = store();
    sign(&store, "a.test");
    let name = apex("a.test");
    let at = [server("192.0.2.1:53")];
    let before_restore = basis(&store, AFTER);
    store
        .put_wait(
            &before_restore,
            &a_wait("a.test"),
            None,
            DsTtlSeen::default(),
        )
        .unwrap();
    let read = held_wait(&store);
    let none = |_: &[u8], _: Option<&[u8; 32]>| HoldWord::None;
    store
        .restore_signing(&restore_of(ID, true, &none), AT)
        .unwrap();
    each_write_is_stale(&store, &before_restore, &name, &read, &at);
}

/// Each write of a look with `basis` is refused, and no row changes.
fn each_write_is_stale(
    store: &SerialWitness,
    basis: &SigningBasis,
    name: &[u8],
    read: &SigningWait,
    at: &[SocketAddr],
) {
    let before = dump(&store.lock());
    assert!(is_stale(store.put_wait(
        basis,
        &a_wait("a.test"),
        None,
        DsTtlSeen::default()
    )));
    assert!(is_stale(store.put_wait(basis, read, Some(read), known(60))));
    assert!(is_stale(store.end_wait(basis, read, None, AT)));
    assert!(is_stale(
        store.saw_parent(basis, &look(name, known(60), at))
    ));
    let held = begun(None);
    assert!(is_stale(store.keep_server(basis, name, at[0], held, None)));
    assert!(is_stale(store.keep_lost(basis, name, held, None)));
    assert_eq!(dump(&store.lock()), before);
}

/// Break: let a look that began before the end of the signing write rows that nothing deletes.
#[test]
fn a_look_after_the_end_of_signing_writes_nothing() {
    // The wait of the apex stays here: the end of signing does not delete waits in this change.
    // The change that makes it delete them lands together with this one, and has the test of it.
    let (_dir, store) = store();
    sign(&store, "a.test");
    let now = basis(&store, AFTER);
    let name = apex("a.test");
    let at = [server("192.0.2.1:53")];
    store
        .saw_parent(&now, &look(&name, known(60), &at))
        .unwrap();
    store
        .put_wait(&now, &a_wait("a.test"), None, DsTtlSeen::default())
        .unwrap();
    let read = held_wait(&store);
    leave(&store, "a.test");
    assert!(rows(&store).parents.is_empty());
    each_write_is_stale(&store, &basis(&store, AFTER), &name, &read, &at);
}

/// Break: mark at the end of a wait of another kind.
#[test]
fn the_end_of_the_first_ds_wait_marks_the_key_of_a_signed_zone() {
    let (_dir, store) = store();
    sign(&store, "a.test");
    let now = basis(&store, AFTER);
    let ready = Some([8; 32]);
    for kind in [WaitKind::Ds, WaitKind::Signature, WaitKind::Unsigned] {
        let wait = SigningWait {
            kind,
            ..a_wait("a.test")
        };
        store
            .put_wait(&now, &wait, None, DsTtlSeen::default())
            .unwrap();
        let read = held_wait(&store);
        assert!(is_stale(store.end_wait(&now, &read, ready, AT)), "{kind:?}");
        store.end_wait(&now, &read, None, AT).unwrap();
        assert_eq!(rows(&store).served_signed[0].ds_ready, None, "{kind:?}");
    }
    let wait = SigningWait {
        kind: WaitKind::Dnskey,
        ..a_wait("a.test")
    };
    store
        .put_wait(&now, &wait, None, DsTtlSeen::default())
        .unwrap();
    store.end_wait(&now, &held_wait(&store), ready, AT).unwrap();
    let marked = rows(&store).served_signed[0].ds_ready.unwrap();
    assert_eq!((marked.key, marked.at), ([8; 32], AT));
}

/// Break: take the smaller TTL, let a later look take the mark of a TTL that is not known away, drop an
/// address, or take a row away that another look sighted again.
#[test]
fn a_look_keeps_the_largest_ttl_and_each_server() {
    let (_dir, store) = store();
    sign(&store, "a.test");
    let now = basis(&store, AFTER);
    let name = apex("a.test");
    let (one, two) = (server("192.0.2.1:53"), server("[2001:db8::1]:53"));
    for (ttl, named) in [
        (known(60), [one]),
        (NO_TTL, [two]),
        (known(30), [two]),
        (DsTtlSeen::default(), [two]),
    ] {
        store.saw_parent(&now, &look(&name, ttl, &named)).unwrap();
    }
    let held = rows(&store);
    assert_eq!(held.parents.len(), 1);
    let expected = DsTtlSeen {
        is_unknown: true,
        ..known(60)
    };
    assert_eq!(held.parents[0].ds_ttl, expected);
    assert_eq!(held.parents[0].lost, None);
    let listed: Vec<_> = held.servers.iter().map(|row| row.server).collect();
    // In the order of the octets of the address, and the first octet of `two` is the smaller one.
    assert_eq!(listed, [two, one]);
    let proved = RunningWait {
        proved_ms: 40,
        ..begun(None)
    };
    let read = begun(None);
    store
        .keep_server(&now, &name, one, read, Some(proved))
        .unwrap();
    // The look that read the wait before is older than the write.
    assert!(is_stale(store.keep_server(&now, &name, one, read, None)));
    for other in [
        RunningWait {
            boot_ms: 101,
            ..proved
        },
        RunningWait {
            boot_id: [6; 16],
            ..proved
        },
        RunningWait {
            restore: Some(ID),
            ..proved
        },
    ] {
        assert!(is_stale(store.keep_server(&now, &name, one, other, None)));
    }
    store.keep_server(&now, &name, two, read, None).unwrap();
    // A row that is gone stays gone.
    assert!(is_stale(store.keep_server(
        &now,
        &name,
        two,
        read,
        Some(proved)
    )));
    let held = rows(&store).servers;
    assert_eq!(held.len(), 1);
    assert_eq!((held[0].server, held[0].wait), (one, proved));
}

/// Break: keep any number of servers, lose one with no mark, or take a mark away that a newer look
/// began again.
#[test]
fn a_server_past_the_limit_marks_the_list_as_not_whole() {
    let (_dir, store) = store();
    sign(&store, "a.test");
    let now = basis(&store, AFTER);
    let name = apex("a.test");
    let many: Vec<SocketAddr> = (0..=MAX_SERVERS_OF_APEX)
        .map(|at| SocketAddr::from(([192, 0, 2, u8::try_from(at).unwrap()], 53)))
        .collect();
    let whole = &many[..MAX_SERVERS_OF_APEX];
    store
        .saw_parent(&now, &look(&name, DsTtlSeen::default(), whole))
        .unwrap();
    assert_eq!(rows(&store).parents[0].lost, None);
    store
        .saw_parent(&now, &look(&name, DsTtlSeen::default(), &many))
        .unwrap();
    let held = rows(&store);
    assert_eq!(held.servers.len(), MAX_SERVERS_OF_APEX);
    assert_eq!(held.parents[0].lost, Some(begun(None)));
    let older = RunningWait {
        boot_ms: 99,
        ..begun(None)
    };
    assert!(is_stale(store.keep_lost(&now, &name, older, None)));
    store.keep_lost(&now, &name, begun(None), None).unwrap();
    assert_eq!(rows(&store).parents[0].lost, None);
    assert!(is_stale(store.keep_lost(&now, &name, begun(None), None)));
}

/// Break: keep a list whole that a bound cut.
#[test]
fn a_look_that_a_bound_cut_marks_the_list_as_not_whole() {
    let (_dir, store) = store();
    sign(&store, "a.test");
    let now = basis(&store, AFTER);
    let name = apex("a.test");
    let cut = ParentLook {
        cut: true,
        ..look(&name, DsTtlSeen::default(), &[])
    };
    store.saw_parent(&now, &cut).unwrap();
    assert_eq!(rows(&store).parents[0].lost, Some(begun(None)));
}

/// Break: clear the end of the first DS wait in one write and begin the new wait in another, take
/// back the end that another key has, or write for a zone that is not served signed.
#[test]
fn an_ended_first_ds_wait_is_taken_back_with_its_new_wait() {
    let (dir, store) = store();
    sign(&store, "a.test");
    let now = basis(&store, AFTER);
    let wait = SigningWait {
        kind: WaitKind::Dnskey,
        ..a_wait("a.test")
    };
    store
        .put_wait(&now, &wait, None, DsTtlSeen::default())
        .unwrap();
    store
        .end_wait(&now, &held_wait(&store), Some([1; 32]), AT)
        .unwrap();
    let ended = dump(&store.lock());

    let other = store.withdraw_ready(&now, [2; 32], &wait, None).unwrap();
    assert_eq!(other, None);
    let unsigned = SigningWait {
        kind: WaitKind::Ds,
        ..a_wait("a.test")
    };
    assert!(is_stale(
        store.withdraw_ready(&now, [1; 32], &unsigned, None)
    ));
    store.fail_next_write();
    store
        .withdraw_ready(&now, [1; 32], &wait, None)
        .unwrap_err();
    assert_eq!(dump(&store.lock()), ended);

    // A stop between the two parts: the new wait does not land, so the end stays too. The
    // trigger goes into the file, past the guard of the store's own connection.
    let file = rusqlite::Connection::open(dir.path().join(sqlite_base::part::FILE)).unwrap();
    file.execute_batch(
        "CREATE TRIGGER no_wait BEFORE INSERT ON signing_waits
         BEGIN SELECT RAISE(ABORT, 'a stop'); END",
    )
    .unwrap();
    store
        .withdraw_ready(&now, [1; 32], &wait, None)
        .unwrap_err();
    file.execute_batch("DROP TRIGGER no_wait").unwrap();
    assert_eq!(dump(&store.lock()), ended);

    let revision = store.withdraw_ready(&now, [1; 32], &wait, None).unwrap();
    assert_eq!(rows(&store).served_signed[0].ds_ready, None);
    let begun_again = held_wait(&store);
    assert_eq!(Some(begun_again.revision), revision);
    assert_eq!(begun_again.kind, WaitKind::Dnskey);
    assert_eq!(begun_again.proved_ms, wait.proved_ms);
    let again = store.withdraw_ready(&now, [1; 32], &wait, None).unwrap();
    assert_eq!(again, None);

    leave(&store, "a.test");
    let now = basis(&store, AFTER);
    assert!(is_stale(store.withdraw_ready(&now, [1; 32], &wait, None)));
}

/// A change of the zone signing key holds the row of the first DS wait, so the end goes alone.
/// Break: write a first wait in that row.
#[test]
fn an_end_is_taken_back_without_a_wait() {
    let (_dir, store) = store();
    sign(&store, "a.test");
    let now = basis(&store, AFTER);
    let wait = SigningWait {
        kind: WaitKind::Dnskey,
        ..a_wait("a.test")
    };
    store
        .put_wait(&now, &wait, None, DsTtlSeen::default())
        .unwrap();
    store
        .end_wait(&now, &held_wait(&store), Some([1; 32]), AT)
        .unwrap();
    let rollover = SigningWait {
        proved_ms: 500,
        goal: 7,
        ..wait
    };
    store
        .put_wait(&now, &rollover, None, DsTtlSeen::default())
        .unwrap();
    let held = held_wait(&store);
    let name = apex("a.test");

    assert!(!store.drop_ready(&now, &name, [2; 32]).unwrap());
    assert!(rows(&store).served_signed[0].ds_ready.is_some());
    assert!(store.drop_ready(&now, &name, [1; 32]).unwrap());
    assert_eq!(rows(&store).served_signed[0].ds_ready, None);
    assert_eq!(held_wait(&store), held);
    assert!(!store.drop_ready(&now, &name, [1; 32]).unwrap());

    leave(&store, "a.test");
    let now = basis(&store, AFTER);
    assert!(is_stale(store.drop_ready(&now, &name, [1; 32])));
}

/// Another key file for the zone of `name`, which was signed by [`sign`].
fn replace_key(store: &SerialWitness, name: &str) {
    let on = BaseRow {
        digest: Some([2; 32]),
        ..base(6)
    };
    // A version that is signed with the other file takes the pointer.
    let target = SigningTarget {
        key_before: Some([5; 32]),
        key_after: Some([6; 32]),
        retired_name: Some(String::from("keys.retired-3.toml")),
        ..signed(name, Some(on), 8)
    };
    store
        .decides(&decision("keys", GENERATION, vec![target]), AT)
        .unwrap();
    store.settles(&command("keys"), &[apex(name)], AT).unwrap();
}

/// Another key file is committed between the read of the caller and its write. Break: leave the
/// comparison of the key file out.
#[test]
fn a_new_wait_for_a_key_file_that_is_gone_is_not_written() {
    let (_dir, store) = store();
    sign(&store, "a.test");
    let now = basis(&store, AFTER);
    let wait = SigningWait {
        kind: WaitKind::Dnskey,
        ..a_wait("a.test")
    };
    store
        .put_wait(&now, &wait, None, DsTtlSeen::default())
        .unwrap();
    store
        .end_wait(&now, &held_wait(&store), Some([1; 32]), AT)
        .unwrap();
    replace_key(&store, "a.test");
    let now = basis(&store, AFTER);
    let before = dump(&store.lock());
    assert!(is_stale(store.put_wait(
        &now,
        &wait,
        None,
        DsTtlSeen::default()
    )));
    assert!(is_stale(store.withdraw_ready(&now, [1; 32], &wait, None)));
    assert_eq!(dump(&store.lock()), before);
    let current = SigningWait {
        key_identity: Some([6; 32]),
        ..wait
    };
    store
        .withdraw_ready(&now, [1; 32], &current, None)
        .unwrap()
        .unwrap();
}

/// Break: make a row of a parent for a mark that is not there.
#[test]
fn the_wait_of_a_mark_makes_no_row_of_a_parent() {
    let (_dir, store) = store();
    sign(&store, "a.test");
    let now = basis(&store, AFTER);
    let name = apex("a.test");
    assert!(is_stale(store.keep_lost(&now, &name, begun(None), None)));
    assert!(rows(&store).parents.is_empty());
}

/// The end of signing of `name`, whose zone was signed at serial 6 by [`sign`].
fn leave(store: &SerialWitness, name: &str) {
    let (_ledger_dir, ledger) = ledger();
    super::restore::asks(
        &ledger,
        "leave",
        &apex(name),
        crate::OverrideWay::Leave,
        [name.as_bytes()[0]; 16],
    );
    let on = BaseRow {
        digest: Some([2; 32]),
        ..base(6)
    };
    let leave = leaves(name, Some(on), None);
    store
        .decides(&decision("leave", DecisionKind::Leave, vec![leave]), AT)
        .unwrap();
}

/// Break: keep what a parent showed after the zone leaves.
#[test]
fn the_end_of_signing_deletes_what_the_parent_showed() {
    let (_dir, store) = store();
    sign(&store, "a.test");
    sign(&store, "b.test");
    let now = basis(&store, AFTER);
    for name in ["a.test", "b.test"] {
        let name = apex(name);
        let named = [server("192.0.2.1:53")];
        store
            .saw_parent(&now, &look(&name, known(60), &named))
            .unwrap();
    }
    leave(&store, "a.test");
    let held = rows(&store);
    assert_eq!(held.parents.len(), 1);
    assert_eq!(held.parents[0].apex, apex("b.test"));
    assert_eq!(held.servers.len(), 1);
    assert_eq!(held.servers[0].apex, apex("b.test"));
}
