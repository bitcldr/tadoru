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

fn look<'a>(apex: &'a [u8], ds_ttl: Option<u32>, named: &'a [SocketAddr]) -> ParentLook<'a> {
    ParentLook {
        apex,
        ds_ttl,
        named,
        begun: begun(None),
    }
}

fn is_stale<T: std::fmt::Debug>(written: Result<T, StoreError>) -> bool {
    matches!(written, Err(StoreError::SigningStale { .. }))
}

/// Break: write over the row of a newer look, or end a wait that another look wrote.
#[test]
fn a_wait_is_written_only_over_the_revision_that_was_read() {
    let (_dir, store) = store();
    sign(&store, "a.test");
    let now = basis(&store, AFTER);
    let wait = a_wait("a.test");
    assert_eq!(store.put_wait(&now, &wait, None).unwrap(), 1);
    assert!(is_stale(store.put_wait(&now, &wait, None)));
    let later = SigningWait {
        proved_ms: 500,
        ..wait.clone()
    };
    assert_eq!(store.put_wait(&now, &later, Some(1)).unwrap(), 2);
    assert!(is_stale(store.put_wait(&now, &wait, Some(1))));
    let held = rows(&store).waits;
    assert_eq!(held.len(), 1);
    assert_eq!(
        (held[0].proved_ms, held[0].goal, held[0].revision),
        (500, 3, 2)
    );
    let key = (wait.apex.as_slice(), WaitKind::Ds);
    assert!(is_stale(store.end_wait(&now, key, 1, None, AT)));
    store.end_wait(&now, key, 2, None, AT).unwrap();
    assert!(rows(&store).waits.is_empty());
}

/// Break: take no look at what stands when a look writes.
#[test]
fn a_look_after_a_restore_writes_nothing() {
    let (_dir, store) = store();
    sign(&store, "a.test");
    let old = basis(&store, AFTER);
    let none = |_: &[u8], _: Option<&[u8; 32]>| HoldWord::None;
    store
        .restore_signing(&restore_of(ID, true, &none), AT)
        .unwrap();
    let name = apex("a.test");
    let at = [server("192.0.2.1:53")];
    let before = dump(&store.lock());
    assert!(is_stale(store.put_wait(&old, &a_wait("a.test"), None)));
    assert!(is_stale(
        store.saw_parent(&old, &look(&name, Some(60), &at))
    ));
    assert!(is_stale(store.keep_server(&old, &name, at[0], None)));
    assert!(is_stale(store.keep_lost(&old, &name, None)));
    assert_eq!(dump(&store.lock()), before);
}

/// Break: mark a zone that is not served signed, or mark at the end of another wait.
#[test]
fn the_end_of_the_first_ds_wait_marks_the_key_of_a_signed_zone() {
    let (_dir, store) = store();
    sign(&store, "a.test");
    let now = basis(&store, AFTER);
    store.put_wait(&now, &a_wait("a.test"), None).unwrap();
    store.put_wait(&now, &a_wait("b.test"), None).unwrap();
    let ready = Some([8; 32]);
    let unsigned = apex("b.test");
    let refused = store.end_wait(&now, (&unsigned, WaitKind::Ds), 1, ready, AT);
    assert!(is_stale(refused));
    assert_eq!(rows(&store).waits.len(), 2, "the refusal keeps the wait");
    let name = apex("a.test");
    store
        .end_wait(&now, (&name, WaitKind::Ds), 1, ready, AT)
        .unwrap();
    let marked = rows(&store).served_signed[0].ds_ready.unwrap();
    assert_eq!((marked.key, marked.at), ([8; 32], AT));
}

/// Break: take the smaller TTL, drop an address, or bring a row back that a wait ended.
#[test]
fn a_look_keeps_the_largest_ttl_and_each_server() {
    let (_dir, store) = store();
    sign(&store, "a.test");
    let now = basis(&store, AFTER);
    let name = apex("a.test");
    let (one, two) = (server("192.0.2.1:53"), server("[2001:db8::1]:53"));
    for (ttl, named) in [(Some(60), [one]), (Some(30), [two]), (None, [two])] {
        store.saw_parent(&now, &look(&name, ttl, &named)).unwrap();
    }
    let held = rows(&store);
    assert_eq!(held.parents.len(), 1);
    assert_eq!(held.parents[0].largest_ds_ttl, Some(60));
    assert_eq!(held.parents[0].lost, None);
    let listed: Vec<_> = held.servers.iter().map(|row| row.server).collect();
    // In the order of the octets of the address, and the first octet of `two` is the smaller one.
    assert_eq!(listed, [two, one]);
    let proved = RunningWait {
        proved_ms: 40,
        ..begun(None)
    };
    store.keep_server(&now, &name, one, Some(proved)).unwrap();
    store.keep_server(&now, &name, two, None).unwrap();
    store.keep_server(&now, &name, two, Some(proved)).unwrap();
    let held = rows(&store).servers;
    assert_eq!(held.len(), 1);
    assert_eq!((held[0].server, held[0].wait), (one, proved));
}

/// Break: keep any number of servers, or lose one with no mark.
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
    store.saw_parent(&now, &look(&name, None, whole)).unwrap();
    assert_eq!(rows(&store).parents[0].lost, None);
    store.saw_parent(&now, &look(&name, None, &many)).unwrap();
    let held = rows(&store);
    assert_eq!(held.servers.len(), MAX_SERVERS_OF_APEX);
    assert_eq!(held.parents[0].lost, Some(begun(None)));
    store.keep_lost(&now, &name, None).unwrap();
    assert_eq!(rows(&store).parents[0].lost, None);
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
            .saw_parent(&now, &look(&name, Some(60), &named))
            .unwrap();
    }
    let (_ledger_dir, ledger) = ledger();
    super::restore::asks(
        &ledger,
        "leave",
        &apex("a.test"),
        crate::OverrideWay::Leave,
        [b'a'; 16],
    );
    let on = BaseRow {
        digest: Some([2; 32]),
        ..base(6)
    };
    let leave = leaves("a.test", Some(on), None);
    store
        .decides(&decision("leave", DecisionKind::Leave, vec![leave]), AT)
        .unwrap();
    let held = rows(&store);
    assert_eq!(held.parents.len(), 1);
    assert_eq!(held.parents[0].apex, apex("b.test"));
    assert_eq!(held.servers.len(), 1);
    assert_eq!(held.servers[0].apex, apex("b.test"));
}
