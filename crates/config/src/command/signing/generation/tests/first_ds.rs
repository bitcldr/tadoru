//! How far the DS record of a signed zone is, with real keys and the rows that a look writes.

use signer::{KeyFile, KeyMode, KeyRole, NewKeyAlgorithm, RolloverState, StoredKey, first_ds_key};
use state::{ParentLook, RunningWait, SigningBasis, SigningWait, StoreError, WaitKind};

use super::*;
use crate::command::signing::show::{DsState, DsWait};

const WEEK: u64 = 7 * DAY;

fn state_of_ds(server: &Server) -> DsState {
    let signing = server.manager.zones().signing();
    let shown = signing.shown(&id(), Clock::Synchronized, None).unwrap();
    assert_eq!(shown.ds.len(), 1);
    shown.ds[0].1
}

/// Write what a look writes, on the store of the running server.
fn write<T>(
    server: &Server,
    call: impl FnOnce(&state::SerialWitness, &SigningBasis) -> Result<T, StoreError>,
) -> T {
    let active = server.manager.generations.current().unwrap();
    let held = server.manager.witness_lock();
    let held = held.as_ref().unwrap();
    held.on_signing(active.map(Revision::value), call).unwrap()
}

fn file_of(disk: &Disk) -> KeyFile {
    let octets = disk.keys.octets(&id()).unwrap();
    KeyFile::read_from(
        &dns_proto::Name::from_text(APEX).unwrap(),
        &mut octets.as_slice(),
    )
    .unwrap()
}

/// The first wait of the zone, with `proved` seconds of it over.
fn wait_of(disk: &Disk, proved: u64) -> SigningWait {
    SigningWait {
        apex: wire(APEX),
        kind: WaitKind::Dnskey,
        restore: None,
        key_identity: Some(*file_of(disk).identity().octets()),
        serial: Some(1),
        needed_ms: WEEK * 1_000,
        proved_ms: proved * 1_000 + 999,
        boot_id: [7; 16],
        boot_ms: 100,
        goal: 0,
        revision: 0,
    }
}

fn caches(proved: u64) -> DsState {
    let needed = WEEK;
    DsState::Wait(DsWait::Caches { proved, needed })
}

/// Put `wait`, and end it with `ready`.
fn end(server: &Server, wait: &SigningWait, ready: [u8; 32]) {
    write(server, |store, basis| {
        let revision = store.put_wait(basis, wait, None, None)?;
        let wait = SigningWait {
            revision,
            ..wait.clone()
        };
        store.end_wait(basis, &wait, Some(ready), at(30))
    });
}

/// The record waits until a look ends the wait for the key that is served, and it waits again where a
/// look takes that back. The time that is proved alone makes nothing ready.
/// Breaks: a wait with its whole time proved is ready. The rows that the server read at its start
/// count. The state is `add now` with no row.
#[test]
fn the_record_can_go_to_the_parent_once_a_look_ended_the_wait() {
    let (disk, _) = Disk::signed();
    let server = disk.start(T0);
    assert_eq!(state_of_ds(&server), DsState::Wait(DsWait::Servers));
    let key = first_ds_key(&file_of(&disk)).unwrap();

    let wait = wait_of(&disk, WEEK + 5);
    let revision = write(&server, |store, basis| {
        store.put_wait(basis, &wait, None, None)
    });
    assert_eq!(state_of_ds(&server), caches(WEEK));
    let read = SigningWait { revision, ..wait };
    write(&server, |store, basis| {
        store.end_wait(basis, &read, Some(key), at(30))
    });
    assert_eq!(state_of_ds(&server), DsState::AddNow);
    drop(server);
    let server = disk.start(T0);
    assert_eq!(state_of_ds(&server), DsState::AddNow);

    let again = wait_of(&disk, 3);
    write(&server, |store, basis| {
        store.withdraw_ready(basis, key, &again, None)
    });
    assert_eq!(state_of_ds(&server), caches(3));
}

/// What was proved for another key says nothing of the key that is served, and a wait that runs for
/// the served key says more than that.
/// Breaks: the key of the proof is not compared. The old proof hides the wait that runs.
#[test]
fn a_proof_for_another_key_is_not_ready() {
    let (disk, _) = Disk::signed();
    let server = disk.start(T0);
    end(&server, &wait_of(&disk, WEEK), [9; 32]);
    assert_eq!(state_of_ds(&server), DsState::Wait(DsWait::OtherKey));
    write(&server, |store, basis| {
        store.put_wait(basis, &wait_of(&disk, 60), None, None)
    });
    assert_eq!(state_of_ds(&server), caches(60));
}

/// A wait that is of a change of the zone signing key, of another key file or of the time before a
/// restore is not the first wait. A list of servers that is not whole is said where no wait runs.
/// Breaks: one of the columns of the row is not compared. The mark of the list is not read.
#[test]
fn a_wait_of_something_else_is_not_the_first_wait() {
    for (column, expected) in [
        ("goal = 1", DsWait::KeyChange),
        ("key_identity = zeroblob(32)", DsWait::Servers),
        ("restore_id = zeroblob(16)", DsWait::Servers),
        ("kind = 'signature'", DsWait::Servers),
    ] {
        let (disk, _) = Disk::signed();
        let server = disk.start(T0);
        write(&server, |store, basis| {
            store.put_wait(basis, &wait_of(&disk, 60), None, None)
        });
        disk.outside(&format!("UPDATE signing_waits SET {column}"));
        assert_eq!(state_of_ds(&server), DsState::Wait(expected), "{column}");
    }

    let (disk, _) = Disk::signed();
    let server = disk.start(T0);
    let begun = RunningWait {
        restore: None,
        proved_ms: 0,
        boot_id: [7; 16],
        boot_ms: 100,
    };
    let look = ParentLook {
        apex: &wire(APEX),
        ds_ttl: None,
        named: &[],
        begun,
        cut: true,
    };
    write(&server, |store, basis| store.saw_parent(basis, &look));
    assert_eq!(state_of_ds(&server), DsState::Wait(DsWait::ServerList));
}

/// The zone was ready. Then the store does not read, its facts are lost, its row is gone, the key file
/// is another one, or the zone does not answer. Each one says "not yet" with its own reason.
/// Breaks: a store that does not read keeps the last answer. The key file is not compared. A zone that
/// does not answer is ready.
#[test]
fn what_hides_the_proof_makes_the_record_wait() {
    let ready = || {
        let (disk, _) = Disk::signed();
        let server = disk.start(T0);
        let key = first_ds_key(&file_of(&disk)).unwrap();
        end(&server, &wait_of(&disk, WEEK), key);
        assert_eq!(state_of_ds(&server), DsState::AddNow);
        (disk, server)
    };
    for sql in [
        "DROP TABLE signing_waits",
        "UPDATE store SET signing_lost = 5",
        "DELETE FROM served_signed",
    ] {
        let (disk, server) = ready();
        disk.outside(sql);
        let unknown = DsState::Wait(DsWait::FactsUnknown);
        assert_eq!(state_of_ds(&server), unknown, "{sql}");
    }

    let (disk, server) = ready();
    disk.keys.put(&id(), &key(APEX).0);
    assert_eq!(state_of_ds(&server), DsState::Wait(DsWait::OtherKeyFile));

    let (_disk, server) = ready();
    let off = format!("enabled = false\n{}", signed_for(14));
    server.save("off", replace(META, &off)).unwrap();
    assert_eq!(state_of_ds(&server), DsState::Wait(DsWait::NotServed));
}

/// While a `[[forward]]` or a stub covers the parent of the zone, no look asks the parent and no wait
/// can end. The record says that, and not that a server lacks something. A record that is ready stays
/// ready, and a route beside the parent changes nothing.
/// Breaks: the forwards are not read. The stubs are not read. The route hides the end of the wait, or
/// a wait that runs hides the route.
#[test]
fn a_route_over_the_parent_is_said() {
    let forward = |suffix: &str| {
        let text = format!("[[forward]]\nsuffix = \"{suffix}\"\nto = [\"192.0.2.53\"]\n");
        replace("server.toml", &text)
    };
    let stub = |apex: &str| {
        let text = format!("name = \"{apex}\"\nkind = \"stub\"\nprimaries = [\"192.0.2.53\"]\n");
        Payload::CreateFile {
            path: format!("zones/{}/zone.toml", apex.replace('.', "-")).into(),
            content: text,
        }
    };
    let ways: [&dyn Fn(&str) -> Payload; 2] = [&forward, &stub];
    let routed = DsState::Wait(DsWait::ParentRouted);
    for way in ways {
        let (disk, _) = Disk::signed();
        let server = disk.start(T0);
        server.save("beside", way("other.example")).unwrap();
        assert_eq!(state_of_ds(&server), DsState::Wait(DsWait::Servers));
        server.save("over", way("test")).unwrap();
        assert_eq!(state_of_ds(&server), routed);
        let wait = wait_of(&disk, 60);
        let put = |store: &state::SerialWitness, basis: &SigningBasis| {
            store.put_wait(basis, &wait, None, None)
        };
        let revision = write(&server, put);
        assert_eq!(state_of_ds(&server), routed);
        let key = first_ds_key(&file_of(&disk)).unwrap();
        let read = SigningWait { revision, ..wait };
        write(&server, |store, basis| {
            store.end_wait(basis, &read, Some(key), at(30))
        });
        assert_eq!(state_of_ds(&server), DsState::AddNow);
    }
}

/// With two keys that a DS can name, neither record can go by this state, also where the proof of the
/// first one is there.
/// Break: the proof of one key makes the records of both ready.
#[test]
fn in_a_change_of_the_key_no_record_can_go() {
    let (disk, _) = Disk::signed();
    let server = disk.start(T0);
    let key = first_ds_key(&file_of(&disk)).unwrap();
    end(&server, &wait_of(&disk, WEEK), key);
    let algorithm = NewKeyAlgorithm::EcdsaP256Sha256;
    let made = |state| StoredKey::generate(algorithm, KeyRole::Csk, state).unwrap();
    let keys = vec![made(RolloverState::Active), made(RolloverState::Incoming)];
    let apex = dns_proto::Name::from_text(APEX).unwrap();
    let file = KeyFile::new(9, &apex, algorithm.into(), KeyMode::Csk, keys).unwrap();
    let held = tempfile::NamedTempFile::new().unwrap();
    file.write_to(held.as_file()).unwrap();
    disk.keys.put(&id(), &std::fs::read(held.path()).unwrap());
    let identity = file.identity();
    let hex: String = (identity.octets().iter())
        .map(|octet| format!("{octet:02x}"))
        .collect();
    disk.outside(&format!("UPDATE served_signed SET key = x'{hex}'"));
    let signing = server.manager.zones().signing();
    let shown = signing.shown(&id(), Clock::Synchronized, None).unwrap();
    let states: Vec<_> = shown.ds.iter().map(|(_, state)| *state).collect();
    assert_eq!(states, [DsState::Wait(DsWait::KeyChange); 2]);
}
