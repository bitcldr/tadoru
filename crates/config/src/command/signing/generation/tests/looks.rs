//! What the looks at the servers of a signed zone read and write, with real keys and the real store.

use state::{RunningWait, SigningWait, WaitKind};

use super::*;
use crate::command::{LookNotWritten, LookWrite, SignedZone};

/// The only zone that a look can ask about.
fn looked_at(server: &Server) -> SignedZone {
    let mut zones = server.manager.zones().signing().zones_to_look_at();
    assert_eq!(zones.len(), 1);
    zones.remove(0)
}

/// The first wait of `seen`, begun.
fn first_wait(seen: &SignedZone) -> SigningWait {
    SigningWait {
        apex: wire(APEX),
        kind: WaitKind::Dnskey,
        restore: None,
        key_identity: Some(*seen.file.identity().octets()),
        serial: Some(seen.version.served_soa().serial.value()),
        needed_ms: 1_000,
        proved_ms: 0,
        boot_id: [7; 16],
        boot_ms: 100,
        goal: 0,
        revision: 0,
    }
}

fn put(
    server: &Server,
    seen: &SignedZone,
    wait: &SigningWait,
    expect: Option<&SigningWait>,
) -> Result<Option<u64>, LookNotWritten> {
    let write = LookWrite::PutWait {
        wait,
        expect,
        ds_ttl: None,
    };
    server.manager.zones().signing().write_look(seen, write)
}

/// Break: give a zone with no policy to a look.
#[test]
fn a_node_with_no_signed_zone_has_nothing_to_look_at() {
    let disk = Disk::new();
    let server = disk.start(T0);
    assert!(
        server
            .manager
            .zones()
            .signing()
            .zones_to_look_at()
            .is_empty()
    );
}

/// Break: lose a write, or write over a row that another look wrote.
#[test]
fn a_look_writes_over_what_it_read() {
    let (disk, serial) = Disk::signed();
    let server = disk.start(T0);
    let seen = looked_at(&server);
    assert_eq!(seen.version.served_soa().serial.value(), serial);
    assert!(seen.waits.is_empty() && seen.ready.is_none() && seen.servers.is_empty());
    let revision = put(&server, &seen, &first_wait(&seen), None).unwrap();

    let read = looked_at(&server);
    let [wait] = read.waits.as_slice() else {
        panic!("{:?}", read.waits);
    };
    assert_eq!(Some(wait.revision), revision);
    // Another look wrote the row in between.
    let again = put(&server, &seen, &first_wait(&seen), None);
    assert!(matches!(again, Err(LookNotWritten::Changed)));

    let key = *read.file.identity().octets();
    let end = LookWrite::EndWait {
        expect: wait,
        ready: Some(key),
        at: at(30),
    };
    server
        .manager
        .zones()
        .signing()
        .write_look(&read, end)
        .unwrap();
    let ended = looked_at(&server);
    assert_eq!(ended.ready, Some(key));
    assert!(ended.waits.is_empty());

    let at_server = LookWrite::SawParent {
        ds_ttl: Some(60),
        named: &["192.0.2.9:53".parse().unwrap()],
        begun: RunningWait {
            restore: None,
            proved_ms: 0,
            boot_id: [7; 16],
            boot_ms: 100,
        },
        cut: true,
    };
    let signing = server.manager.zones().signing();
    signing.write_look(&ended, at_server).unwrap();
    let seen = looked_at(&server);
    assert_eq!(seen.servers.len(), 1);
    assert!(seen.lost.is_some());
}

/// Break: refuse a write because a save made another version.
#[test]
fn a_save_that_keeps_the_key_file_keeps_the_look() {
    let (disk, serial) = Disk::signed();
    let server = disk.start(T0);
    let seen = looked_at(&server);
    server.edit("edit", serial + 1, 7).unwrap();
    put(&server, &seen, &first_wait(&seen), None).unwrap();
    let read = looked_at(&server);
    assert!(read.version.served_soa().serial.value() > serial);
    assert_eq!(read.waits.len(), 1);
}

fn is_changed(written: &Result<Option<u64>, LookNotWritten>) -> bool {
    matches!(written, Err(LookNotWritten::Changed))
}

/// Break: write for a key file that is not in place any more.
#[test]
fn a_new_key_file_between_the_read_and_the_write_writes_nothing() {
    let (disk, _) = Disk::signed();
    let server = disk.start(T0);
    let seen = looked_at(&server);
    disk.keys.put(&id(), &key(APEX).0);
    let written = put(&server, &seen, &first_wait(&seen), None);
    assert!(is_changed(&written), "{written:?}");
    // The key file is not the one that signed, so no look asks about the zone.
    assert!(
        server
            .manager
            .zones()
            .signing()
            .zones_to_look_at()
            .is_empty()
    );
}

/// Break: write for an apex that is not served signed any more.
#[test]
fn an_end_of_signing_between_the_read_and_the_write_writes_nothing() {
    let (disk, _) = Disk::signed();
    let server = disk.start(T0);
    let seen = looked_at(&server);
    // What the end of signing does to the row of the apex.
    disk.outside("DELETE FROM served_signed");
    let written = put(&server, &seen, &first_wait(&seen), None);
    assert!(is_changed(&written), "{written:?}");
}

/// Break: take the last restore of the write for that of the read.
#[test]
fn a_restore_between_the_read_and_the_write_writes_nothing() {
    let (disk, _) = Disk::signed();
    let server = disk.start(T0);
    let seen = looked_at(&server);
    drop(server);
    disk.outside("UPDATE store SET last_restore = x'01010101010101010101010101010101'");
    let server = disk.start(T0);
    let written = put(&server, &seen, &first_wait(&seen), None);
    assert!(is_changed(&written), "{written:?}");
}
